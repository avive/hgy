#!/usr/bin/env bash
# Standalone reproducible release pipeline for the Hyperground (`hgy`) CLI.
#
# Runs supply-chain and zero-test-doubles checks against the open-source client workspace, builds
# deterministic release tarballs with fixed `SOURCE_DATE_EPOCH`, remapped source paths (`/bba`),
# and `HGY_BUILD_COMMIT` stamped into `hgy version --json`, writes per-target open build receipts,
# emits deterministic `HGY-PROVENANCE.json` (when reproducibility is verified), stamps `install.sh`,
# and writes sorted `SHA384SUMS`.

set -euo pipefail
umask 022

CALLER_PWD="$(pwd)"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OPEN_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$OPEN_ROOT"
# Persistent per-pass Cargo target caches for container builds.
# Native (macOS) passes stay uncached: their RUSTFLAGS name the checkout's path.
# shellcheck source=release-build-cache.sh
source "$SCRIPT_DIR/release-build-cache.sh"

DEFAULT_TARGETS="x86_64-unknown-linux-musl,aarch64-unknown-linux-musl,aarch64-apple-darwin,x86_64-apple-darwin"
# SHA-384 digest of the development placeholder key body (comment/blank lines stripped) in
# RELEASE_SIGNING_KEY.pub. Production builds fail closed if this key body is still present
# unless --allow-dev-key is explicitly passed.
DEV_PLACEHOLDER_KEY_BODY_SHA384="a6b9f185a411be7729cc3a552b8c57ebce6a1d639c25516b62c6eeb39c972551265ec5fbe34a5202bc94f8cc721d0a42"
# Prebuilt digest-pinned builder images for rust-toolchain.toml channel 1.101.0 (trixie)
# with cmake, musl-tools, and musl targets preinstalled (built once via build-builder-images.sh).
PINNED_RUST_1_101_0_AMD64="hg-builder@sha256:ded36945d3a63ebc0d06f5171630617a3668bf643195c73d0ae38f4a000438c9"
PINNED_RUST_1_101_0_ARM64="hg-builder@sha256:f4b13b2744332d5e22cc769feafc164771cf9df484d83fb9a8d4982f3e4cbf76"
VERSION=""
TARGETS="$DEFAULT_TARGETS"
OUT_DIR=""
USE_CONTAINER=0
BUILDER_IMAGE=""
BUILDER_IMAGE_AMD64=""
BUILDER_IMAGE_ARM64=""
BUILD_JOBS="${CARGO_BUILD_JOBS:-}"
SINGLE_PASS=0
WITH_GATES=0
SKIP_CHECKS=0
CHECK_ONLY=0
ASSETS_ONLY=0
ALLOW_DEV_KEY=0
# A Linux pass needs more than 5 GB when it compiles `hgy` itself, and Docker's memory is fixed. So two
# run at the same time, and all four only when Docker has the memory for them. The macOS passes don't
# use Docker's memory.
MAX_CONTAINER_PASSES=2
FOUR_PASSES_DOCKER_BYTES=$((28 * 1024 * 1024 * 1024))

usage() {
    cat <<'EOF'
Usage: scripts/release-build.sh [OPTIONS]

Options:
  --version <vX.Y.Z>           Release version tag bound into SHA384SUMS signature (must match v<workspace version>)
  --targets <csv>              Comma-separated rustc target triples
                               (default: x86_64-unknown-linux-musl,aarch64-unknown-linux-musl,aarch64-apple-darwin,x86_64-apple-darwin)
  --out-dir <dir>              Output directory for deterministic tarballs, HGY-PROVENANCE.json,
                               SKILL.md, install.sh, and SHA384SUMS (default: dist/release-<version>)
  --container                  Build Linux targets (*-unknown-linux-musl, *-unknown-linux-gnu) inside prebuilt
                               digest-pinned builder containers (linux/amd64 or linux/arm64), two passes at
                               a time, or four when Docker has 28 GiB of memory, while building both passes of
                               the Apple Darwin targets natively on macOS. The first failed pass stops the
                               others.
  --builder-image <img>        Override container builder image for all architectures (production builds require
                               a digest-pinned <repo>@sha256:<64-hex>; defaults to prebuilt hg-builder 1.101.0 digests)
  --builder-image-amd64 <img>  Override container builder image specifically for linux/amd64 builds
                               (default for 1.101.0: hg-builder@sha256:ded36945...; production requires @sha256:<64-hex>)
  --builder-image-arm64 <img>  Override container builder image specifically for linux/arm64 builds
                               (default for 1.101.0: hg-builder@sha256:f4b13b27...; production requires @sha256:<64-hex>)
  --jobs <N>                   Cap parallel Cargo jobs inside container and native builds (also honors CARGO_BUILD_JOBS)
  --cold                       Build both container passes of every Linux target from empty Cargo target
                               caches (HG_BUILD_CACHE=cold does the same; HG_BUILD_CACHE=off uses no cache)
  --single-pass                Skip the second reproducibility build pass (dry runs with --allow-dev-key only)
  --allow-dev-key              Explicitly allow dry-run checks/packaging with the development placeholder RELEASE_SIGNING_KEY.pub
  --with-gates                 Also run cargo-deny, clippy, and nextest (--profile gate) on the open workspace before building
                               (off by default; fast clean-tree, zero-test-doubles, and key checks always run)
  --skip-checks                Skip cargo-deny, clippy, nextest, and cargo-tree preflight gates
  --check-only                 Run hygiene and release-key checks (plus gates if --with-gates) and exit without building
  --assets-only                Assemble HGY-PROVENANCE.json, SKILL.md, stamped install.sh, and SHA384SUMS
                               in --out-dir without compiling (production requires verified per-target .open-receipt.json files)
  -h, --help                   Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --version)
            VERSION="${2:?missing value for --version}"
            shift 2
            ;;
        --targets)
            TARGETS="${2:?missing value for --targets}"
            shift 2
            ;;
        --out-dir)
            OUT_DIR="${2:?missing value for --out-dir}"
            shift 2
            ;;
        --container)
            USE_CONTAINER=1
            shift
            ;;
        --builder-image)
            BUILDER_IMAGE="${2:?missing value for --builder-image}"
            shift 2
            ;;
        --builder-image-amd64)
            BUILDER_IMAGE_AMD64="${2:?missing value for --builder-image-amd64}"
            shift 2
            ;;
        --builder-image-arm64)
            BUILDER_IMAGE_ARM64="${2:?missing value for --builder-image-arm64}"
            shift 2
            ;;
        --jobs)
            BUILD_JOBS="${2:?missing value for --jobs}"
            shift 2
            ;;
        --cold)
            HG_BUILD_CACHE_MODE="cold"
            shift
            ;;
        --single-pass)
            SINGLE_PASS=1
            shift
            ;;
        --allow-dev-key)
            ALLOW_DEV_KEY=1
            shift
            ;;
        --with-gates)
            WITH_GATES=1
            shift
            ;;
        --skip-checks)
            SKIP_CHECKS=1
            shift
            ;;
        --check-only)
            CHECK_ONLY=1
            shift
            ;;
        --assets-only)
            ASSETS_ONLY=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "error: unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

if [[ -n "$BUILD_JOBS" && ! "$BUILD_JOBS" =~ ^[1-9][0-9]*$ ]]; then
    echo "error: --jobs / CARGO_BUILD_JOBS must be a positive integer, got '$BUILD_JOBS'" >&2
    exit 2
fi
if [[ -n "$BUILD_JOBS" ]]; then
    export CARGO_BUILD_JOBS="$BUILD_JOBS"
fi

hg_cache_check_mode || exit 2

if [[ "$SKIP_CHECKS" -eq 1 && "$WITH_GATES" -eq 1 ]]; then
    echo "error: --skip-checks and --with-gates are contradictory and cannot be combined" >&2
    exit 2
fi

if [[ "$SINGLE_PASS" -eq 1 && "$ALLOW_DEV_KEY" -eq 0 ]]; then
    echo "error: --single-pass is allowed only for dry runs with --allow-dev-key (production CLI releases require two-pass reproducibility verification)" >&2
    exit 2
fi

CLI_MANIFEST="$OPEN_ROOT/crates/bba-cli/Cargo.toml"
CLI_VER=""
if [[ -f "$CLI_MANIFEST" ]]; then
    CLI_VER="$(awk '
        /^\[package\][[:space:]]*$/ { in_section = 1; next }
        /^\[/ { in_section = 0 }
        in_section && /^version[[:space:]]*=/ {
            if (match($0, /"[^"]+"/)) {
                print substr($0, RSTART + 1, RLENGTH - 2)
                exit
            }
        }
    ' "$CLI_MANIFEST")"
fi
if [[ -n "$CLI_VER" ]]; then
    HGY_VER="$CLI_VER"
    HGY_VER_SOURCE="crates/bba-cli/Cargo.toml [package]"
else
    HGY_VER="$(awk '
        /^\[workspace\.package\][[:space:]]*$/ { in_section = 1; next }
        /^\[/ { in_section = 0 }
        in_section && /^version[[:space:]]*=/ {
            if (match($0, /"[^"]+"/)) {
                print substr($0, RSTART + 1, RLENGTH - 2)
                exit
            }
        }
    ' "$OPEN_ROOT/Cargo.toml")"
    HGY_VER_SOURCE="Cargo.toml [workspace.package]"
fi
if [[ -z "$HGY_VER" ]]; then
    echo "error: could not read hgy version from $CLI_MANIFEST or $OPEN_ROOT/Cargo.toml" >&2
    exit 1
fi
EXPECTED_VERSION="v${HGY_VER}"

if [[ -z "$VERSION" ]]; then
    VERSION="$EXPECTED_VERSION"
fi

if [[ ! "$VERSION" =~ ^v[0-9]+\.[0-9]+\.[0-9]+([+-][A-Za-z0-9._-]+)?$ ]]; then
    echo "error: invalid --version '$VERSION' (expected semantic tag like v1.0.0)" >&2
    exit 2
fi

if [[ "$VERSION" != "$EXPECTED_VERSION" ]]; then
    echo "error: --version '$VERSION' does not match $HGY_VER_SOURCE version '$HGY_VER' (expected '$EXPECTED_VERSION')" >&2
    exit 2
fi

if [[ -z "$OUT_DIR" ]]; then
    OUT_DIR="$OPEN_ROOT/dist/release-$VERSION"
elif [[ "$OUT_DIR" != /* ]]; then
    OUT_DIR="$CALLER_PWD/$OUT_DIR"
fi

require_cmd() {
    if ! command -v "$1" >/dev/null 2>&1; then
        echo "error: required command '$1' not found in PATH" >&2
        exit 1
    fi
}

sha384_of_file() {
    if command -v sha384sum >/dev/null 2>&1; then
        sha384sum "$1" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 384 "$1" | awk '{print $1}'
    else
        echo "error: neither sha384sum nor shasum found in PATH" >&2
        exit 1
    fi
}

# The 2,592 key bytes in the file "$1", which has the form of RELEASE_SIGNING_KEY.pub.
release_pubkey_raw() {
    grep -vE '^[[:space:]]*(#|-----|$)' "$1" | tr -d '[:space:]' | openssl base64 -d -A
}

# The same key as a standard PUBLIC KEY PEM, the form that openssl reads: the fixed 22-byte
# ML-DSA-87 SubjectPublicKeyInfo header (RFC 9881), then the key bytes.
render_release_pubkey_pem() {
    local key_bytes
    key_bytes="$(release_pubkey_raw "$1" | wc -c | tr -d '[:space:]')"
    if [[ "$key_bytes" != "2592" ]]; then
        echo "error: $1 holds a key of ${key_bytes:-0} bytes (an ML-DSA-87 public key has 2592)" >&2
        return 1
    fi
    echo "-----BEGIN PUBLIC KEY-----"
    {
        printf '\060\202\012\062\060\013\006\011\140\206\110\001\145\003\004\003\023\003\202\012\041\000'
        release_pubkey_raw "$1"
    } | openssl base64
    echo "-----END PUBLIC KEY-----"
}

sha256_of_file() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | awk '{print $1}'
    else
        echo "error: neither sha256sum nor shasum found in PATH" >&2
        exit 1
    fi
}

find_gnu_tar() {
    if command -v gtar >/dev/null 2>&1 && gtar --version 2>/dev/null | grep -qi "GNU tar"; then
        echo "gtar"
        return 0
    fi
    if command -v tar >/dev/null 2>&1 && tar --version 2>/dev/null | grep -qi "GNU tar"; then
        echo "tar"
        return 0
    fi
    echo "error: GNU tar (gtar or GNU tar) is required for reproducible --sort=name/--mtime/--numeric-owner archives" >&2
    exit 1
}

verify_zero_test_doubles_gate() {
    require_cmd cargo

    echo "==> verify production hgy carries zero test-doubles feature"
    check_zero_test_doubles() {
        local manifest="$1"
        local pkg="$2"
        local target_triple="$3"
        local pos_tree prod_tree
        if ! pos_tree="$(cargo tree --manifest-path "$manifest" --offline --locked --target "$target_triple" -e normal,build -p "$pkg" --features test-doubles -f '{p} {f}')"; then
            echo "error: cargo tree positive control command failed for $pkg (target=$target_triple)" >&2
            exit 1
        fi
        if [[ -z "$pos_tree" || "$pos_tree" != *test-doubles* ]]; then
            echo "error: cargo tree positive control failed to detect test-doubles feature on $pkg (target=$target_triple)!" >&2
            exit 1
        fi
        if ! prod_tree="$(cargo tree --manifest-path "$manifest" --offline --locked --target "$target_triple" -e normal,build -p "$pkg" -f '{p} {f}')"; then
            echo "error: production cargo tree command failed for $pkg (target=$target_triple)" >&2
            exit 1
        fi
        if [[ -z "$prod_tree" || ( "$prod_tree" != "${pkg} "* && "$prod_tree" != *$'\n'"${pkg} "* ) ]]; then
            echo "error: production cargo tree returned incomplete output for $pkg (target=$target_triple)" >&2
            exit 1
        fi
        if [[ "$prod_tree" == *test-doubles* ]]; then
            echo "error: production $pkg dependency tree contains test-doubles (target=$target_triple)!" >&2
            exit 1
        fi
    }
    IFS=',' read -r -a _cli_tree_targets <<< "$TARGETS"
    for _t in ${_cli_tree_targets[@]+"${_cli_tree_targets[@]}"}; do
        _t="${_t// /}"
        [[ -z "$_t" ]] && continue
        check_zero_test_doubles "$OPEN_ROOT/Cargo.toml" "hgy" "$_t"
    done
    echo "OK: zero test-doubles verified for requested hgy targets."
}

run_open_supply_chain_gates() {
    require_cmd cargo

    echo "==> [1/5] cargo-deny (open workspace)"
    cargo deny --manifest-path "$OPEN_ROOT/Cargo.toml" check advisories licenses bans sources

    echo "==> [2/5] cargo clippy (open workspace, --offline --locked -D warnings)"
    cargo clippy --manifest-path "$OPEN_ROOT/Cargo.toml" --workspace --all-targets --offline --locked -- -D warnings

    local gate_log flaky_names=""
    gate_log="$(mktemp "${TMPDIR:-/tmp}/hg-open-release-gates.XXXXXX")"
    run_gate_nextest() {
        local label="$1"; shift
        echo "$label"
        local step_log="${gate_log}.step"
        if ! "$@" --final-status-level flaky 2>&1 | tee "$step_log"; then
            rm -f "$step_log" "$gate_log"
            exit 1
        fi
        cat "$step_log" >> "$gate_log"
        rm -f "$step_log"
    }

    run_gate_nextest "==> [3/5] cargo nextest (open workspace, --profile gate --offline --locked)" \
        cargo nextest run --manifest-path "$OPEN_ROOT/Cargo.toml" --workspace --profile gate --offline --locked --hide-progress-bar

    run_gate_nextest "==> [4/5] cargo nextest (open hgy --features test-doubles, --profile gate --offline --locked)" \
        cargo nextest run --manifest-path "$OPEN_ROOT/Cargo.toml" -p hgy --features test-doubles --profile gate --offline --locked --hide-progress-bar

    flaky_names="$(awk '
        /^[[:space:]]*FLAKY[[:space:]]+\[/ {
            sub(/^[[:space:]]*FLAKY[[:space:]]+\[[^]]*\][[:space:]]*/, "")
            sub(/^\([0-9]+\/[0-9]+\)[[:space:]]*/, "")
            sub(/^\(TRY[[:space:]]+[0-9]+\/[0-9]+\)[[:space:]]*/, "")
            if (NF >= 2) print $1 " " $2
            else if (NF == 1) print $1
        }
    ' "$gate_log" | sort -u | tr '\n' ' ' | sed 's/[[:space:]]*$//')"
    local summary_flaky=0
    if grep -Eq 'Summary[[:space:]]+\[[^]]*\].*\([1-9][0-9]*[[:space:]]+flaky\)' "$gate_log"; then
        summary_flaky=1
    fi
    rm -f "$gate_log"

    echo "==> [5/5] verify production hgy carries zero test-doubles feature"
    verify_zero_test_doubles_gate
    if [[ -n "$flaky_names" || "$summary_flaky" -eq 1 ]]; then
        echo "WARNING: open gate suite PASSED WITH RETRIES (flaky tests): ${flaky_names:-<see nextest output>}" >&2
        GATES_HAD_RETRIES=1
    else
        echo "OK: all 5 open-workspace mechanical supply-chain and hygiene gates passed (zero retries)."
        GATES_HAD_RETRIES=0
    fi
}

if [[ "$CHECK_ONLY" -eq 0 && "$ASSETS_ONLY" -eq 0 && "$ALLOW_DEV_KEY" -eq 0 ]]; then
    require_cmd git
    if [[ -n "$(git -C "$OPEN_ROOT" status --porcelain)" ]]; then
        echo "error: refusing production hgy release build from dirty checkout (commit or clean all changes first)" >&2
        exit 1
    fi
fi

if [[ "$WITH_GATES" -eq 1 && "$SKIP_CHECKS" -eq 0 ]]; then
    run_open_supply_chain_gates
elif [[ "$SKIP_CHECKS" -eq 0 && ( "$ASSETS_ONLY" -eq 0 || "$ALLOW_DEV_KEY" -eq 0 ) ]]; then
    verify_zero_test_doubles_gate
fi

RELEASE_PUBKEY_PATH="$OPEN_ROOT/RELEASE_SIGNING_KEY.pub"
if [[ ! -f "$RELEASE_PUBKEY_PATH" ]]; then
    echo "error: missing $RELEASE_PUBKEY_PATH" >&2
    exit 1
fi
# RELEASE_SIGNING_KEY.pub is the one source of the key. The PEM beside it is the same key for
# openssl, so a release never ships two files that hold different keys.
require_cmd openssl
RELEASE_PUBKEY_PEM_PATH="$OPEN_ROOT/RELEASE_SIGNING_KEY.pub.pem"
if ! render_release_pubkey_pem "$RELEASE_PUBKEY_PATH" | cmp -s - "$RELEASE_PUBKEY_PEM_PATH"; then
    echo "error: $RELEASE_PUBKEY_PEM_PATH is missing, or is not the key in $RELEASE_PUBKEY_PATH as a standard PUBLIC KEY PEM" >&2
    exit 1
fi
if [[ "$ALLOW_DEV_KEY" -eq 0 ]]; then
    PUBKEY_BODY_TMP="$(mktemp)"
    trap 'rm -f "$PUBKEY_BODY_TMP"' EXIT
    tr -d '\r' < "$RELEASE_PUBKEY_PATH" | grep -vE '^[[:space:]]*(#|$)' > "$PUBKEY_BODY_TMP" || true
    PUBKEY_BODY_SHA384="$(sha384_of_file "$PUBKEY_BODY_TMP")"
    rm -f "$PUBKEY_BODY_TMP"
    trap - EXIT
    if [[ "$PUBKEY_BODY_SHA384" == "$DEV_PLACEHOLDER_KEY_BODY_SHA384" ]]; then
        echo "error: refusing release check/packaging with development placeholder key in $RELEASE_PUBKEY_PATH (replace with founder offline ML-DSA-87 public key, or pass --allow-dev-key for dry runs)" >&2
        exit 1
    fi
fi

if [[ "$CHECK_ONLY" -eq 1 ]]; then
    if [[ "$WITH_GATES" -eq 1 ]]; then
        if [[ "${GATES_HAD_RETRIES:-0}" -eq 1 ]]; then
            echo "NOTE: open hgy release gates PASSED WITH RETRIES for $VERSION."
        else
            echo "OK: open hgy release gates and preflight checks passed for $VERSION."
        fi
    else
        echo "OK: open hgy release fast preflight passed for $VERSION; full gates NOT run (pass --with-gates to run clippy/nextest/deny)."
    fi
    exit 0
fi

export TZ=UTC
export LC_ALL=C

mkdir -p "$OUT_DIR"
STAGE_ROOT="$(mktemp -d)"
SUMS_TMP=""
INSTALLER_TMP=""
RECEIPT_TMP=""
PROV_TMP=""
cleanup_release_temps() {
    if [[ -n "$SUMS_TMP" && -e "$SUMS_TMP" ]]; then
        rm -f "$SUMS_TMP"
    fi
    if [[ -n "$INSTALLER_TMP" && -e "$INSTALLER_TMP" ]]; then
        rm -f "$INSTALLER_TMP"
    fi
    if [[ -n "$RECEIPT_TMP" && -e "$RECEIPT_TMP" ]]; then
        rm -f "$RECEIPT_TMP"
    fi
    if [[ -n "$PROV_TMP" && -e "$PROV_TMP" ]]; then
        rm -f "$PROV_TMP"
    fi
    if [[ -n "$STAGE_ROOT" && -d "$STAGE_ROOT" ]]; then
        rm -rf "$STAGE_ROOT"
    fi
}
trap cleanup_release_temps EXIT

REQUESTED_TARGETS=()
IFS=',' read -r -a RAW_TARGET_LIST <<< "$TARGETS"
for raw_target in ${RAW_TARGET_LIST[@]+"${RAW_TARGET_LIST[@]}"}; do
    target="$(echo "$raw_target" | tr -d '[:space:]')"
    [[ -z "$target" ]] && continue
    REQUESTED_TARGETS+=("$target")
done
if [[ "${#REQUESTED_TARGETS[@]}" -eq 0 ]]; then
    echo "error: --targets must specify at least one target triple" >&2
    exit 2
fi

require_cmd git
TOOLCHAIN_TOML="$OPEN_ROOT/rust-toolchain.toml"
RUST_TOOLCHAIN="$(awk '
    /^\[toolchain\][[:space:]]*$/ { in_section = 1; next }
    /^\[/ { in_section = 0 }
    in_section && /^channel[[:space:]]*=/ {
        if (match($0, /"[^"]+"/)) {
            print substr($0, RSTART + 1, RLENGTH - 2)
            exit
        }
    }
' "$TOOLCHAIN_TOML")"
if [[ -z "$RUST_TOOLCHAIN" ]]; then
    echo "error: could not read [toolchain].channel from $TOOLCHAIN_TOML" >&2
    exit 1
fi
OPEN_COMMIT="$(git -C "$OPEN_ROOT" rev-parse HEAD 2>/dev/null || true)"
if [[ -z "$OPEN_COMMIT" ]]; then
    echo "error: could not resolve git commit for $OPEN_ROOT" >&2
    exit 1
fi
CARGO_LOCK_PATH="$OPEN_ROOT/Cargo.lock"
if [[ -L "$CARGO_LOCK_PATH" || ! -f "$CARGO_LOCK_PATH" ]]; then
    echo "error: missing or symlinked lockfile '$CARGO_LOCK_PATH'" >&2
    exit 1
fi
CARGO_LOCK_SHA256="$(sha256_of_file "$CARGO_LOCK_PATH")"
if [[ ! "$CARGO_LOCK_SHA256" =~ ^[0-9a-f]{64}$ ]]; then
    echo "error: failed to compute SHA-256 of '$CARGO_LOCK_PATH'" >&2
    exit 1
fi

is_linux_target() {
    case "$1" in
        x86_64-unknown-linux-musl|aarch64-unknown-linux-musl|x86_64-unknown-linux-gnu|aarch64-unknown-linux-gnu)
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}

is_darwin_target() {
    case "$1" in
        aarch64-apple-darwin|x86_64-apple-darwin)
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}

resolve_container_image_for_target() {
    local target="$1"
    local img=""
    case "$target" in
        x86_64-unknown-linux-musl|x86_64-unknown-linux-gnu)
            if [[ -n "$BUILDER_IMAGE_AMD64" ]]; then
                img="$BUILDER_IMAGE_AMD64"
            elif [[ -n "$BUILDER_IMAGE" ]]; then
                img="$BUILDER_IMAGE"
            elif [[ "$RUST_TOOLCHAIN" == "1.101.0" ]]; then
                img="$PINNED_RUST_1_101_0_AMD64"
            else
                echo "error: no default digest-pinned linux/amd64 builder image configured for toolchain '$RUST_TOOLCHAIN'; pass --builder-image-amd64 <repo>@sha256:<64-hex>" >&2
                exit 2
            fi
            ;;
        aarch64-unknown-linux-musl|aarch64-unknown-linux-gnu)
            if [[ -n "$BUILDER_IMAGE_ARM64" ]]; then
                img="$BUILDER_IMAGE_ARM64"
            elif [[ -n "$BUILDER_IMAGE" ]]; then
                img="$BUILDER_IMAGE"
            elif [[ "$RUST_TOOLCHAIN" == "1.101.0" ]]; then
                img="$PINNED_RUST_1_101_0_ARM64"
            else
                echo "error: no default digest-pinned linux/arm64 builder image configured for toolchain '$RUST_TOOLCHAIN'; pass --builder-image-arm64 <repo>@sha256:<64-hex>" >&2
                exit 2
            fi
            ;;
        *)
            echo "error: container build does not support target '$target'" >&2
            exit 2
            ;;
    esac
    if [[ "$ALLOW_DEV_KEY" -eq 0 && ! "$img" =~ ^[^[:space:]]+@sha256:[0-9a-f]{64}$ ]]; then
        echo "error: production container builds require a digest-pinned builder image (<repo>@sha256:<64-hex>), refusing mutable reference '$img' for target '$target'" >&2
        exit 2
    fi
    printf '%s\n' "$img"
}

receipt_str_field() {
    local file="$1"
    local key="$2"
    awk -v k="$key" '
        $0 ~ "^[[:space:]]*\"" k "\"[[:space:]]*:[[:space:]]*\"[^\"]+\"[[:space:]]*,?[[:space:]]*$" {
            s = $0
            sub(/^[[:space:]]*"[^"]+"[[:space:]]*:[[:space:]]*"/, "", s)
            sub(/"[[:space:]]*,?[[:space:]]*$/, "", s)
            print s
            found = 1
            exit
        }
        END { if (!found) exit 1 }
    ' "$file"
}

receipt_bool_field() {
    local file="$1"
    local key="$2"
    awk -v k="$key" '
        $0 ~ "^[[:space:]]*\"" k "\"[[:space:]]*:[[:space:]]*(true|false)[[:space:]]*,?[[:space:]]*$" {
            s = $0
            sub(/^[[:space:]]*"[^"]+"[[:space:]]*:[[:space:]]*/, "", s)
            sub(/[[:space:]]*,?[[:space:]]*$/, "", s)
            print s
            found = 1
            exit
        }
        END { if (!found) exit 1 }
    ' "$file"
}

receipt_int_field() {
    local file="$1"
    local key="$2"
    awk -v k="$key" '
        $0 ~ "^[[:space:]]*\"" k "\"[[:space:]]*:[[:space:]]*[0-9]+[[:space:]]*,?[[:space:]]*$" {
            s = $0
            sub(/^[[:space:]]*"[^"]+"[[:space:]]*:[[:space:]]*/, "", s)
            sub(/[[:space:]]*,?[[:space:]]*$/, "", s)
            print s
            found = 1
            exit
        }
        END { if (!found) exit 1 }
    ' "$file"
}

# Reject characters that would break JSON formatting in provenance/receipt fields.
require_safe_json_str() {
    local val="$1" label="$2"
    if [[ -z "$val" ]] || [[ "$val" =~ [[:cntrl:]\"\\] ]]; then
        echo "error: unsafe character in '$label': '$val'" >&2
        exit 1
    fi
}

# Publish only "native", allowlisted public image references, or the bare "sha256:<64-hex>"
# digest in public HGY-PROVENANCE.json so private registry hostnames or namespaces never leak.
sanitize_provenance_builder_image() {
    local img="$1"
    case "$img" in
        native|custom-dev-image)
            printf '%s\n' "$img"
            ;;
        *)
            if [[ "$img" =~ ^(hg-builder|rust|docker\.io/library/rust)@sha256:[0-9a-f]{64}$ ]]; then
                printf '%s\n' "$img"
            elif [[ "$img" =~ @(sha256:[0-9a-f]{64})$ ]]; then
                printf '%s\n' "${BASH_REMATCH[1]}"
            elif [[ "$img" =~ ^sha256:[0-9a-f]{64}$ ]]; then
                printf '%s\n' "$img"
            else
                printf 'custom-dev-image\n'
            fi
            ;;
    esac
}

# Validate archive member structure strictly (no symlinks, hardlinks, traversal, special files,
# directory-for-file swaps, duplicates, or unexpected entries) and return the SHA-384 hex digest
# of the extracted hgy binary member.
verify_archive_and_extract_hgy_sha384() {
    local target="$1"
    local archive_path="$2"
    if [[ -L "$archive_path" || ! -f "$archive_path" ]]; then
        echo "error: release archive '$archive_path' is missing or symlinked" >&2
        exit 1
    fi
    require_cmd tar
    local pkg_dir="hgy-${VERSION}-${target}"
    local member="${pkg_dir}/hgy"
    local tar_list tar_verbose
    if ! tar_list="$(TAR_OPTIONS= tar -tzf "$archive_path")"; then
        echo "error: failed to list members of release archive '$archive_path'" >&2
        exit 1
    fi
    if ! tar_verbose="$(TAR_OPTIONS= tar -tvzf "$archive_path")"; then
        echo "error: failed to inspect entry metadata in release archive '$archive_path'" >&2
        exit 1
    fi
    local check_res dir_count has_pubkey
    if ! check_res="$(printf '%s\n' "$tar_list" | awk -v pkg="$pkg_dir" -v member="$member" '
        index($0, "\r") > 0 { bad = 1; exit }
        {
            if ($0 == "" || $0 ~ /^\//) { bad = 1; exit }
            if ($0 == ".." || $0 ~ /^\.\.\// || $0 ~ /\/\.\.\// || $0 ~ /\/\.\.$/) { bad = 1; exit }
            if ($0 == pkg || $0 == (pkg "/")) {
                if (seen_dir++) { bad = 1; exit }
                next
            }
            if ($0 == member) {
                if (seen_bin++) { bad = 1; exit }
                next
            }
            if ($0 == (pkg "/RELEASE_SIGNING_KEY.pub")) {
                if (seen_pub++) { bad = 1; exit }
                next
            }
            if ($0 == (pkg "/SKILL.md")) {
                if (seen_skill++) { bad = 1; exit }
                next
            }
            bad = 1; exit
        }
        END {
            if (bad || NR == 0 || seen_bin != 1) exit 1
            printf "%d %d\n", seen_dir + 0, seen_pub + 0
        }
    ')"; then
        echo "error: release archive '$archive_path' failed strict member allowlist check" >&2
        exit 1
    fi
    dir_count="${check_res%% *}"
    has_pubkey="${check_res##* }"
    local list_lines verbose_lines
    list_lines="$(printf '%s\n' "$tar_list" | wc -l | tr -d '[:space:]')"
    verbose_lines="$(printf '%s\n' "$tar_verbose" | wc -l | tr -d '[:space:]')"
    if [[ "$list_lines" != "$verbose_lines" ]]; then
        echo "error: release archive '$archive_path' entry count mismatch" >&2
        exit 1
    fi
    if ! printf '%s\n' "$tar_verbose" | awk -v expected_dirs="$dir_count" -v pkg="$pkg_dir" '
        /^d/ {
            if ($NF != pkg && $NF != (pkg "/")) { bad = 1; exit }
            d++
            next
        }
        /^-/ { next }
        { bad = 1; exit }
        END { if (bad || NR == 0 || (d + 0) != (expected_dirs + 0)) exit 1 }
    '; then
        echo "error: release archive '$archive_path' contains non-regular or non-directory entries (symlinks/hardlinks/directory swaps refused)" >&2
        exit 1
    fi
    local extract_dir="$STAGE_ROOT/verify-extract/${target}"
    rm -rf "$extract_dir"
    mkdir -p "$extract_dir"
    chmod 0700 "$extract_dir"
    if [[ "$has_pubkey" -eq 1 ]]; then
        local extracted_pub="$extract_dir/RELEASE_SIGNING_KEY.pub"
        if ! ( set -o pipefail; TAR_OPTIONS= tar -xOzf "$archive_path" "${pkg_dir}/RELEASE_SIGNING_KEY.pub" > "$extracted_pub" ); then
            echo "error: failed to extract embedded RELEASE_SIGNING_KEY.pub from '$archive_path'" >&2
            exit 1
        fi
        local want_pub_sha got_pub_sha
        want_pub_sha="$(sha384_of_file "$RELEASE_PUBKEY_PATH")"
        got_pub_sha="$(sha384_of_file "$extracted_pub")"
        if [[ "$got_pub_sha" != "$want_pub_sha" ]]; then
            echo "error: embedded RELEASE_SIGNING_KEY.pub in '$archive_path' does not match '$RELEASE_PUBKEY_PATH'" >&2
            exit 1
        fi
    fi
    local extracted_bin="$extract_dir/hgy"
    if ! ( set -o pipefail; TAR_OPTIONS= tar -xOzf "$archive_path" "$member" > "$extracted_bin" ); then
        echo "error: failed to extract '$member' from '$archive_path'" >&2
        exit 1
    fi
    if [[ -L "$extracted_bin" || ! -f "$extracted_bin" || ! -s "$extracted_bin" ]]; then
        echo "error: extracted binary '$member' from '$archive_path' is missing, empty, or symlinked" >&2
        exit 1
    fi
    sha384_of_file "$extracted_bin"
}

verify_target_open_receipt() {
    local target="$1"
    local archive_name="hgy-${VERSION}-${target}.tar.gz"
    local receipt_path="$OUT_DIR/hgy-${VERSION}-${target}.open-receipt.json"
    if [[ ! -f "$receipt_path" || -L "$receipt_path" ]]; then
        echo "error: missing or symlinked verified open receipt '$receipt_path' required for --assets-only provenance assembly of '$target'" >&2
        exit 1
    fi
    local r_ver r_target r_arch r_arch_sha r_p1 r_p2 r_repro r_clean r_open r_lock r_tc r_img r_epoch actual_arch_sha actual_bin_sha
    r_ver="$(receipt_str_field "$receipt_path" version)" || { echo "error: invalid 'version' in $receipt_path" >&2; exit 1; }
    r_target="$(receipt_str_field "$receipt_path" target)" || { echo "error: invalid 'target' in $receipt_path" >&2; exit 1; }
    r_arch="$(receipt_str_field "$receipt_path" archive_name)" || { echo "error: invalid 'archive_name' in $receipt_path" >&2; exit 1; }
    r_arch_sha="$(receipt_str_field "$receipt_path" archive_sha384)" || { echo "error: invalid 'archive_sha384' in $receipt_path" >&2; exit 1; }
    r_p1="$(receipt_str_field "$receipt_path" binary_pass1_sha384)" || { echo "error: invalid 'binary_pass1_sha384' in $receipt_path" >&2; exit 1; }
    r_p2="$(receipt_str_field "$receipt_path" binary_pass2_sha384)" || { echo "error: invalid 'binary_pass2_sha384' in $receipt_path" >&2; exit 1; }
    r_repro="$(receipt_bool_field "$receipt_path" reproducible_two_build_verified)" || { echo "error: invalid 'reproducible_two_build_verified' in $receipt_path" >&2; exit 1; }
    r_clean="$(receipt_bool_field "$receipt_path" clean_source_verified)" || { echo "error: invalid 'clean_source_verified' in $receipt_path" >&2; exit 1; }
    r_open="$(receipt_str_field "$receipt_path" open_commit)" || { echo "error: invalid 'open_commit' in $receipt_path" >&2; exit 1; }
    r_lock="$(receipt_str_field "$receipt_path" cargo_lock_sha256)" || { echo "error: invalid 'cargo_lock_sha256' in $receipt_path" >&2; exit 1; }
    r_tc="$(receipt_str_field "$receipt_path" rust_toolchain)" || { echo "error: invalid 'rust_toolchain' in $receipt_path" >&2; exit 1; }
    r_img="$(receipt_str_field "$receipt_path" builder_image)" || { echo "error: invalid 'builder_image' in $receipt_path" >&2; exit 1; }
    r_epoch="$(receipt_int_field "$receipt_path" source_date_epoch)" || { echo "error: invalid 'source_date_epoch' in $receipt_path" >&2; exit 1; }

    if [[ "$r_ver" != "$VERSION" || "$r_target" != "$target" || "$r_arch" != "$archive_name" ]]; then
        echo "error: open receipt $receipt_path identity mismatch (version=$r_ver target=$r_target archive=$r_arch)" >&2
        exit 1
    fi
    if [[ "$r_repro" != "true" ]]; then
        echo "error: open receipt $receipt_path is not two-pass verified (reproducible_two_build_verified=$r_repro)" >&2
        exit 1
    fi
    if [[ "$ALLOW_DEV_KEY" -eq 0 && "$r_clean" != "true" ]]; then
        echo "error: refusing rehearsal open receipt $receipt_path in production assembly (clean_source_verified=$r_clean; rebuild cleanly without --allow-dev-key)" >&2
        exit 1
    fi
    if [[ ! "$r_p1" =~ ^[0-9a-f]{96}$ || "$r_p1" != "$r_p2" ]]; then
        echo "error: open receipt $receipt_path has invalid or mismatched pass SHA-384 digests" >&2
        exit 1
    fi
    if [[ "$r_open" != "$OPEN_COMMIT" ]]; then
        echo "error: open receipt $receipt_path commit mismatch (receipt open=$r_open vs checkout open=$OPEN_COMMIT)" >&2
        exit 1
    fi
    if [[ ! "$r_lock" =~ ^[0-9a-f]{64}$ || "$r_lock" != "$CARGO_LOCK_SHA256" ]]; then
        echo "error: open receipt $receipt_path Cargo.lock SHA-256 mismatch (receipt=$r_lock vs checkout=$CARGO_LOCK_SHA256)" >&2
        exit 1
    fi
    if [[ "$r_tc" != "$RUST_TOOLCHAIN" ]]; then
        echo "error: open receipt $receipt_path rust_toolchain '$r_tc' does not match pinned '$RUST_TOOLCHAIN'" >&2
        exit 1
    fi
    if [[ "$ALLOW_DEV_KEY" -eq 0 && "$r_img" != "native" && ! "$r_img" =~ ^[^[:space:]]+@sha256:[0-9a-f]{64}$ && ! "$r_img" =~ ^sha256:[0-9a-f]{64}$ ]]; then
        echo "error: open receipt $receipt_path has non-digest-pinned builder_image '$r_img'" >&2
        exit 1
    fi
    require_safe_json_str "$r_img" "builder_image"
    actual_arch_sha="$(sha384_of_file "$OUT_DIR/$archive_name")"
    if [[ "$r_arch_sha" != "$actual_arch_sha" ]]; then
        echo "error: open receipt $receipt_path archive_sha384 '$r_arch_sha' does not match $archive_name actual SHA-384 '$actual_arch_sha'" >&2
        exit 1
    fi
    actual_bin_sha="$(verify_archive_and_extract_hgy_sha384 "$target" "$OUT_DIR/$archive_name")" || exit 1
    if [[ "$actual_bin_sha" != "$r_p1" || "$actual_bin_sha" != "$r_p2" ]]; then
        echo "error: open receipt $receipt_path binary_pass1_sha384 '$r_p1' does not match extracted hgy SHA-384 '$actual_bin_sha' in $archive_name" >&2
        exit 1
    fi
}

CLI_REPRO_VERIFIED=false
CLEAN_SOURCE_VERIFIED=false
BUILT_ARTIFACTS=()
if [[ "$ASSETS_ONLY" -eq 0 ]]; then
    GNU_TAR="$(find_gnu_tar)"
    require_cmd gzip

    export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "$OPEN_ROOT" log -1 --format=%ct)}"
    if [[ "$ALLOW_DEV_KEY" -eq 0 ]]; then
        if [[ -n "$(git -C "$OPEN_ROOT" status --porcelain)" ]]; then
            echo "error: refusing production hgy release build from dirty checkout (commit or clean all changes first)" >&2
            exit 1
        fi
        if git -C "$OPEN_ROOT" rev-parse -q --verify "refs/tags/$VERSION" >/dev/null 2>&1; then
            open_tag_commit="$(git -C "$OPEN_ROOT" rev-parse -q --verify "refs/tags/$VERSION^{commit}" 2>/dev/null || true)"
            if [[ -z "$open_tag_commit" || "$open_tag_commit" != "$OPEN_COMMIT" ]]; then
                echo "error: git tag '$VERSION' already exists on a different commit (${open_tag_commit:-non-commit} != HEAD $OPEN_COMMIT); bump version in Cargo.toml before cutting a new release" >&2
                exit 1
            fi
        fi
        CLEAN_SOURCE_VERIFIED=true
    fi

    HOST_OS="$(uname -s)"
    HOST_TRIPLE="$(rustc -vV 2>/dev/null | awk '/^host:/ { print $2 }' || true)"
    CARGO_HOME_DIR="${CARGO_HOME:-$HOME/.cargo}"
    if [[ "$CARGO_HOME_DIR" != /* ]]; then
        CARGO_HOME_DIR="$CALLER_PWD/$CARGO_HOME_DIR"
    fi
    BASE_RUSTFLAGS="${RUSTFLAGS:-}"

    # Pre-validate every requested target (and digest-pinned container image) before starting any long compilation.
    NEED_DOCKER=0
    NEED_HOST_CARGO=0
    for target in "${REQUESTED_TARGETS[@]}"; do
        if [[ "$USE_CONTAINER" -eq 1 ]] && is_linux_target "$target"; then
            NEED_DOCKER=1
            resolve_container_image_for_target "$target" >/dev/null
        elif is_darwin_target "$target"; then
            if [[ "$HOST_OS" != "Darwin" ]]; then
                echo "error: Apple target '$target' requires a macOS host (current OS: $HOST_OS)" >&2
                exit 2
            fi
            NEED_HOST_CARGO=1
        elif is_linux_target "$target"; then
            if [[ "$HOST_OS" == "Darwin" ]]; then
                echo "error: Linux target '$target' on macOS requires --container (or a Linux host)" >&2
                exit 2
            fi
            NEED_HOST_CARGO=1
        else
            echo "error: unsupported target triple '$target' for scripts/release-build.sh" >&2
            exit 2
        fi
    done

    if [[ "$NEED_DOCKER" -eq 1 ]]; then
        require_cmd docker
        docker_memory="$(docker info --format '{{.MemTotal}}' 2>/dev/null || true)"
        if [[ "$docker_memory" =~ ^[0-9]+$ && "$docker_memory" -ge "$FOUR_PASSES_DOCKER_BYTES" ]]; then
            MAX_CONTAINER_PASSES=4
        fi
    fi
    if [[ "$NEED_HOST_CARGO" -eq 1 ]]; then
        require_cmd cargo
        require_cmd rustup
        require_cmd rustc
        native_rel="$(rustc -vV | awk '/^release:/ { print $2 }')"
        if [[ "$native_rel" != "$RUST_TOOLCHAIN" ]]; then
            echo "error: native rustc release (${native_rel:-unknown}) does not match pinned toolchain ($RUST_TOOLCHAIN)" >&2
            exit 1
        fi
        installed_host_targets="$(rustup target list --installed)"
        for target in "${REQUESTED_TARGETS[@]}"; do
            if [[ "$USE_CONTAINER" -eq 1 ]] && is_linux_target "$target"; then
                continue
            fi
            if ! printf '%s\n' "$installed_host_targets" | grep -Fxq "$target"; then
                echo "error: rustup target '$target' is not installed on host (run: rustup target add $target)" >&2
                exit 1
            fi
        done
    fi

    # RUSTFLAGS of the container passes; part of the build cache key.
    hgy_container_rustflags() {
        printf '%s' "${BASE_RUSTFLAGS:+$BASE_RUSTFLAGS }--remap-path-prefix=/work=/bba --remap-path-prefix=/cargo-host=/cargo --remap-path-prefix=/usr/local/cargo=/cargo --remap-path-prefix=/tmp/target-pass=/bba-target"
    }

    build_cli_once_container() {
        local target="$1"
        local pass_label="$2"
        local pass_out_dir="$3"
        local image="$4"
        local cid_file="$5"
        local cache_volume="${6:-}"
        local cache_mount=()
        if [[ -n "$cache_volume" ]]; then
            cache_mount=(-v "$cache_volume:/tmp/target-pass")
        fi
        local docker_platform=""
        local expected_host=""
        case "$target" in
            x86_64-unknown-linux-musl|x86_64-unknown-linux-gnu)
                docker_platform="linux/amd64"
                expected_host="x86_64-unknown-linux-gnu"
                ;;
            aarch64-unknown-linux-musl|aarch64-unknown-linux-gnu)
                docker_platform="linux/arm64"
                expected_host="aarch64-unknown-linux-gnu"
                ;;
            *)
                echo "error: container build does not support target '$target'" >&2
                exit 2
                ;;
        esac

        local mount_cargo=()
        if [[ -d "$CARGO_HOME_DIR" ]]; then
            mount_cargo=(-v "$CARGO_HOME_DIR:/cargo-host:ro")
        fi
        local jobs_env=()
        if [[ -n "$BUILD_JOBS" ]]; then
            jobs_env=(-e "CARGO_BUILD_JOBS=$BUILD_JOBS")
        fi
        local run_label=()
        if [[ -n "${HG_DOCKER_RUN_ID:-}" ]]; then
            run_label=(--label "hg.release.run=${HG_DOCKER_RUN_ID}")
        fi
        local container_rustflags
        container_rustflags="$(hgy_container_rustflags)"

        echo "==> Container CLI build pass $pass_label (target=$target, platform=$docker_platform, image=$image${BUILD_JOBS:+, jobs=$BUILD_JOBS})"
        docker run --rm \
            --cidfile "$cid_file" \
            --platform "$docker_platform" \
            ${run_label[@]+"${run_label[@]}"} \
            -v "$OPEN_ROOT:/work:ro" \
            -v "$pass_out_dir:/out" \
            ${cache_mount[@]+"${cache_mount[@]}"} \
            ${mount_cargo[@]+"${mount_cargo[@]}"} \
            ${jobs_env[@]+"${jobs_env[@]}"} \
            -e TZ=UTC \
            -e LC_ALL=C \
            -e DEBIAN_FRONTEND=noninteractive \
            -e SOURCE_DATE_EPOCH="$SOURCE_DATE_EPOCH" \
            -e HGY_BUILD_COMMIT="$OPEN_COMMIT" \
            -e CONST_RANDOM_SEED="$OPEN_COMMIT" \
            -e EXPECTED_HOST="$expected_host" \
            -e EXPECTED_TOOLCHAIN="$RUST_TOOLCHAIN" \
            -e CLI_TARGET="$target" \
            -e OUT_BASENAME="hgy" \
            -e RUSTFLAGS="$container_rustflags" \
            -e HG_LOCAL_PACKAGES="$HGY_LOCAL_PACKAGES" \
            "$image" \
            sh -eu -c '
                container_host="$(rustc -vV | awk "/^host:/ { print \$2 }")"
                if [ "$container_host" != "$EXPECTED_HOST" ]; then
                    echo "error: container rustc host ($container_host) does not match expected host ($EXPECTED_HOST) for $CLI_TARGET" >&2
                    exit 1
                fi
                container_rel="$(rustc -vV | awk "/^release:/ { print \$2 }")"
                if [ "$container_rel" != "$EXPECTED_TOOLCHAIN" ]; then
                    echo "error: container rustc release ($container_rel) does not match pinned toolchain ($EXPECTED_TOOLCHAIN)" >&2
                    exit 1
                fi
                case "$CLI_TARGET" in
                    *-musl)
                        need_pkgs=""
                        command -v musl-gcc >/dev/null 2>&1 || need_pkgs="$need_pkgs musl-tools"
                        command -v cmake >/dev/null 2>&1 || need_pkgs="$need_pkgs cmake"
                        if [ -n "$need_pkgs" ]; then
                            apt-get update -qq && apt-get install -y -qq --no-install-recommends $need_pkgs >/dev/null
                        fi
                        if ! rustup target list --installed | grep -Fxq "$CLI_TARGET"; then
                            rustup target add "$CLI_TARGET" >/dev/null
                        fi
                        case "$CLI_TARGET" in
                            x86_64-unknown-linux-musl)
                                export CC_x86_64_unknown_linux_musl=musl-gcc
                                export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=musl-gcc
                                ;;
                            aarch64-unknown-linux-musl)
                                export CC_aarch64_unknown_linux_musl=musl-gcc
                                export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=musl-gcc
                                ;;
                        esac
                        ;;
                    *-gnu)
                        if ! command -v cmake >/dev/null 2>&1; then
                            apt-get update -qq && apt-get install -y -qq --no-install-recommends cmake >/dev/null
                        fi
                        ;;
                esac
                export CARGO_TARGET_DIR="/tmp/target-pass"
                # A cached target keeps third-party dependencies only: our own packages are always
                # compiled from /work (cargo judges freshness by file times, not content).
                if [ -d "$CARGO_TARGET_DIR/$CLI_TARGET/release" ] && [ -n "${HG_LOCAL_PACKAGES:-}" ]; then
                    set --
                    for p in $HG_LOCAL_PACKAGES; do set -- "$@" -p "$p"; done
                    if [ -d /cargo-host/registry ]; then
                        CARGO_HOME=/cargo-host cargo clean --release --offline --manifest-path /work/Cargo.toml --target "$CLI_TARGET" "$@"
                    else
                        cargo clean --release --manifest-path /work/Cargo.toml --target "$CLI_TARGET" "$@"
                    fi
                fi
                if [ -d /cargo-host/registry ]; then
                    export CARGO_HOME="/cargo-host"
                    cargo build --release --offline --locked --manifest-path /work/Cargo.toml -p hgy --target "$CLI_TARGET"
                else
                    cargo build --release --locked --manifest-path /work/Cargo.toml -p hgy --target "$CLI_TARGET"
                fi
                built_bin="$CARGO_TARGET_DIR/$CLI_TARGET/release/hgy"
                if [ ! -f "$built_bin" ]; then
                    echo "error: expected compiled binary at $built_bin" >&2
                    exit 1
                fi
                case "$CLI_TARGET" in
                    *-musl)
                        if ldd "$built_bin" 2>&1 | grep -qiE "libc\.so|libstdc\+\+|=> /"; then
                            echo "error: musl binary $built_bin unexpectedly dynamically links host shared libraries" >&2
                            ldd "$built_bin" >&2 || true
                            exit 1
                        fi
                        ;;
                esac
                ver_json="$("$built_bin" version --json)"
                if ! printf "%s" "$ver_json" | grep -Eq "\"build_commit\":[[:space:]]*\"${HGY_BUILD_COMMIT}\""; then
                    echo "error: built hgy version --json build_commit mismatch (expected ${HGY_BUILD_COMMIT}): ${ver_json}" >&2
                    exit 1
                fi
                cp "$built_bin" "/out/$OUT_BASENAME"
            '
    }

    build_cli_once_native() {
        local target="$1"
        local pass_label="$2"
        local pass_out_dir="$3"
        local out_bin="$pass_out_dir/hgy"
        local pass_target_dir="$STAGE_ROOT/native-target/${target}/pass-${pass_label}"
        rm -rf "$pass_target_dir"
        local jobs_args=()
        if [[ -n "$BUILD_JOBS" ]]; then
            jobs_args=(-j "$BUILD_JOBS")
        fi
        local native_rustflags="${BASE_RUSTFLAGS:+$BASE_RUSTFLAGS }--remap-path-prefix=$OPEN_ROOT=/bba --remap-path-prefix=$CARGO_HOME_DIR=/cargo --remap-path-prefix=$pass_target_dir=/bba-target"

        echo "==> Native CLI build pass $pass_label (target=$target${BUILD_JOBS:+, jobs=$BUILD_JOBS})"
        HGY_BUILD_COMMIT="$OPEN_COMMIT" \
        CONST_RANDOM_SEED="$OPEN_COMMIT" \
        RUSTFLAGS="$native_rustflags" \
        CARGO_TARGET_DIR="$pass_target_dir" \
            cargo build --release --manifest-path "$OPEN_ROOT/Cargo.toml" --offline --locked ${jobs_args[@]+"${jobs_args[@]}"} -p hgy --target "$target"
        local built_bin="$pass_target_dir/$target/release/hgy"
        if [[ ! -f "$built_bin" ]]; then
            echo "error: expected compiled binary at $built_bin" >&2
            exit 1
        fi
        if [[ -n "$HOST_TRIPLE" && "$target" == "$HOST_TRIPLE" ]]; then
            local ver_json
            ver_json="$("$built_bin" version --json)"
            if ! printf '%s' "$ver_json" | grep -Eq "\"build_commit\":[[:space:]]*\"${OPEN_COMMIT}\""; then
                echo "error: built native hgy ($target) version --json build_commit mismatch (expected ${OPEN_COMMIT}): ${ver_json}" >&2
                exit 1
            fi
        fi
        cp "$built_bin" "$out_bin"
        rm -rf "$pass_target_dir"
    }

    verify_repo_unchanged_after_cli_build() {
        local now_open
        now_open="$(git -C "$OPEN_ROOT" rev-parse HEAD 2>/dev/null || true)"
        if [[ "$now_open" != "$OPEN_COMMIT" ]]; then
            echo "error: repository commit changed during CLI build ($OPEN_COMMIT -> ${now_open:-missing}); run from a clean static checkout" >&2
            exit 1
        fi
        if [[ "$ALLOW_DEV_KEY" -eq 0 ]]; then
            if [[ -n "$(git -C "$OPEN_ROOT" status --porcelain)" ]]; then
                echo "error: working tree became dirty during production CLI release build; run from a clean static checkout" >&2
                exit 1
            fi
        fi
    }

    echo "==> Building reproducible hgy CLI releases in parallel for version $VERSION (SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH, targets=${#REQUESTED_TARGETS[@]}, two_pass=$((1 - SINGLE_PASS)))"

    LOG_DIR="$STAGE_ROOT/logs"
    CID_DIR="$STAGE_ROOT/cids"
    mkdir -p "$LOG_DIR" "$CID_DIR"

    # One worker per pass, in a container or native. Each pass has its own target directory.
    # WORKER_STATES is waiting, running, done, failed or stopped.
    WORKER_TARGETS=()
    WORKER_LABELS=()
    WORKER_IMAGES=()
    WORKER_CACHE_VOLS=()
    WORKER_STATES=()
    WORKER_PIDS=()

    add_worker() {
        WORKER_TARGETS+=("$1")
        WORKER_LABELS+=("$2")
        WORKER_IMAGES+=("$3")
        WORKER_CACHE_VOLS+=("${4:-}")
        WORKER_STATES+=("waiting")
        WORKER_PIDS+=("")
    }

    # Never call it in a condition: that would switch `set -e` off inside the build.
    start_worker() {
        local i="$1"
        local target="${WORKER_TARGETS[$i]}"
        local label="${WORKER_LABELS[$i]}"
        local image="${WORKER_IMAGES[$i]}"
        local log="$LOG_DIR/${target}.${label}"
        local out_root="$STAGE_ROOT/pass-out/${target}"
        if [[ "$image" == "native" ]]; then
            build_cli_once_native "$target" "${label#pass-}" "$out_root/$label" >"$log.out" 2>"$log.err" &
        else
            build_cli_once_container "$target" "${label#pass-}" "$out_root/$label" "$image" \
                "$CID_DIR/${target}.${label}" "${WORKER_CACHE_VOLS[$i]}" >"$log.out" 2>"$log.err" &
        fi
        WORKER_PIDS[$i]="$!"
        WORKER_STATES[$i]="running"
    }

    print_worker_log() {
        local log="$LOG_DIR/${WORKER_TARGETS[$1]}.${WORKER_LABELS[$1]}"
        if [[ -s "$log.out" ]]; then cat "$log.out"; fi
        if [[ -s "$log.err" ]]; then cat "$log.err" >&2; fi
    }

    # Stop a native build with every process below it: cargo's compilers outlive cargo.
    stop_process_tree() {
        local child
        for child in $(pgrep -P "$1" 2>/dev/null || true); do
            stop_process_tree "$child"
        done
        kill -TERM "$1" 2>/dev/null || true
    }

    # Stop the workers that still run, and wait until they are gone. A container outlives its
    # `docker run` client, so it is killed by its own ID. The loop repeats because a container can
    # appear after the first try.
    stop_running_workers() {
        local i cid still_running
        local deadline=$(( $(date +%s) + 60 ))
        while :; do
            still_running=""
            for i in "${!WORKER_PIDS[@]}"; do
                [[ "${WORKER_STATES[$i]}" == "running" ]] || continue
                if ! kill -0 "${WORKER_PIDS[$i]}" 2>/dev/null; then
                    wait "${WORKER_PIDS[$i]}" 2>/dev/null || true
                    WORKER_STATES[$i]="stopped"
                    continue
                fi
                still_running="${still_running:+$still_running, }${WORKER_TARGETS[$i]} ${WORKER_LABELS[$i]}"
                if [[ "${WORKER_IMAGES[$i]}" == "native" ]]; then
                    stop_process_tree "${WORKER_PIDS[$i]}"
                else
                    cid="$(cat "$CID_DIR/${WORKER_TARGETS[$i]}.${WORKER_LABELS[$i]}" 2>/dev/null || true)"
                    if [[ -n "$cid" ]]; then
                        docker kill "$cid" >/dev/null 2>&1 || true
                    fi
                fi
            done
            [[ -n "$still_running" ]] || return 0
            if [[ "$(date +%s)" -ge "$deadline" ]]; then
                echo "error: still running 60 seconds after the stop: $still_running" >&2
                return 0
            fi
            sleep 1
        done
    }

    TARGET_IMAGES=()
    CACHE_KEYS=()
    CACHE_STATES_1=()
    CACHE_STATES_2=()
    CACHE_KINDS=()
    CACHE_VOLS_1=()
    CACHE_VOLS_2=()
    # The workspace's own packages, removed from the cache before every build so our code is
    # always compiled from this checkout; a rehearsal never shares a release build's caches.
    HGY_LOCAL_PACKAGES="$(hg_cache_local_packages "$OPEN_ROOT/Cargo.lock")"
    HGY_CACHE_KIND="hgy"
    if [[ "$CLEAN_SOURCE_VERIFIED" != "true" || "$ALLOW_DEV_KEY" -eq 1 ]]; then
        HGY_CACHE_KIND="hgy-dev"
    fi

    for target in "${REQUESTED_TARGETS[@]}"; do
        pass_dir_a="$STAGE_ROOT/pass-out/${target}/pass-1"
        pass_dir_b="$STAGE_ROOT/pass-out/${target}/pass-2"
        mkdir -p "$pass_dir_a"
        chmod 0700 "$pass_dir_a"
        if [[ "$SINGLE_PASS" -eq 0 ]]; then
            mkdir -p "$pass_dir_b"
            chmod 0700 "$pass_dir_b"
        fi
        if [[ "$USE_CONTAINER" -eq 1 ]] && is_linux_target "$target"; then
            recorded_image="$(resolve_container_image_for_target "$target")"
            TARGET_IMAGES+=("$recorded_image")
            cache_key=""; cache_vol_1=""; cache_vol_2=""; cache_state_1=""; cache_state_2=""
            if [[ "$HG_BUILD_CACHE_MODE" != "off" ]]; then
                cache_key="$(hg_cache_key "$OPEN_ROOT/Cargo.lock" "$TOOLCHAIN_TOML" "$recorded_image" "$target" "$(hgy_container_rustflags)")"
                cache_vol_1="$(hg_cache_name "$HGY_CACHE_KIND" "$target" 1 "$cache_key")"
                cache_vol_2="$(hg_cache_name "$HGY_CACHE_KIND" "$target" 2 "$cache_key")"
                cache_warm_1=0
                hg_cache_volume_warm "$cache_vol_1" && cache_warm_1=1
                cache_plan="$(hg_cache_plan "$HGY_CACHE_KIND" "$target" "$cache_key" "$cache_warm_1")"
                cache_state_1="$(hg_cache_prepare_volume "$cache_vol_1" "${cache_plan% *}")" || exit 1
                if [[ "$SINGLE_PASS" -eq 0 ]]; then
                    cache_state_2="$(hg_cache_prepare_volume "$cache_vol_2" "${cache_plan#* }")" || exit 1
                fi
                echo "==> Build cache ($HG_BUILD_CACHE_MODE) for $target: key $cache_key; pass 1 $cache_state_1${cache_state_2:+, pass 2 $cache_state_2}"
            fi
            CACHE_KEYS+=("$cache_key")
            CACHE_STATES_1+=("$cache_state_1")
            CACHE_STATES_2+=("$cache_state_2")
            CACHE_KINDS+=("$HGY_CACHE_KIND")
            CACHE_VOLS_1+=("$cache_vol_1")
            CACHE_VOLS_2+=("$cache_vol_2")
            add_worker "$target" "pass-1" "$recorded_image" "$cache_vol_1"
            if [[ "$SINGLE_PASS" -eq 0 ]]; then
                add_worker "$target" "pass-2" "$recorded_image" "$cache_vol_2"
            fi
        else
            TARGET_IMAGES+=("native")
            CACHE_KEYS+=("")
            CACHE_STATES_1+=("")
            CACHE_STATES_2+=("")
            CACHE_KINDS+=("")
            CACHE_VOLS_1+=("")
            CACHE_VOLS_2+=("")
            add_worker "$target" "pass-1" "native"
            if [[ "$SINGLE_PASS" -eq 0 ]]; then
                add_worker "$target" "pass-2" "native"
            fi
        fi
    done

    # Look at all workers once a second, so that the first failed pass ends the build at once.
    FAILED_WORKER=""
    FAILED_RC=0
    while :; do
        running=0
        running_containers=0
        for idx in "${!WORKER_PIDS[@]}"; do
            [[ "${WORKER_STATES[$idx]}" == "running" ]] || continue
            if kill -0 "${WORKER_PIDS[$idx]}" 2>/dev/null; then
                running=$((running + 1))
                if [[ "${WORKER_IMAGES[$idx]}" != "native" ]]; then
                    running_containers=$((running_containers + 1))
                fi
                continue
            fi
            w_rc=0
            wait "${WORKER_PIDS[$idx]}" || w_rc=$?
            if [[ "$w_rc" -ne 0 ]]; then
                WORKER_STATES[$idx]="failed"
                FAILED_WORKER="$idx"
                FAILED_RC="$w_rc"
                break 2
            fi
            WORKER_STATES[$idx]="done"
        done
        for idx in "${!WORKER_PIDS[@]}"; do
            [[ "${WORKER_STATES[$idx]}" == "waiting" ]] || continue
            if [[ "${WORKER_IMAGES[$idx]}" != "native" ]]; then
                [[ "$running_containers" -lt "$MAX_CONTAINER_PASSES" ]] || continue
                running_containers=$((running_containers + 1))
            fi
            running=$((running + 1))
            start_worker "$idx"
        done
        [[ "$running" -gt 0 ]] || break
        sleep 1
    done

    if [[ -n "$FAILED_WORKER" ]]; then
        stop_running_workers
        for idx in "${!WORKER_PIDS[@]}"; do
            case "${WORKER_STATES[$idx]}" in
                stopped) echo "==> Stopped after the failure: ${WORKER_TARGETS[$idx]} ${WORKER_LABELS[$idx]}" >&2 ;;
                waiting) echo "==> Not started after the failure: ${WORKER_TARGETS[$idx]} ${WORKER_LABELS[$idx]}" >&2 ;;
            esac
        done
        print_worker_log "$FAILED_WORKER"
        echo "error: build worker failed (target=${WORKER_TARGETS[$FAILED_WORKER]}, stage=${WORKER_LABELS[$FAILED_WORKER]}, exit=$FAILED_RC)" >&2
        exit "$FAILED_RC"
    fi
    for idx in "${!WORKER_PIDS[@]}"; do
        print_worker_log "$idx"
    done

    verify_repo_unchanged_after_cli_build

    t_idx=0
    while [[ "$t_idx" -lt "${#REQUESTED_TARGETS[@]}" ]]; do
        target="${REQUESTED_TARGETS[$t_idx]}"
        recorded_image="${TARGET_IMAGES[$t_idx]}"
        target_cache_key="${CACHE_KEYS[$t_idx]}"
        target_cache_state_1="${CACHE_STATES_1[$t_idx]}"
        target_cache_state_2="${CACHE_STATES_2[$t_idx]}"
        target_cache_kind="${CACHE_KINDS[$t_idx]}"
        target_cache_vol_1="${CACHE_VOLS_1[$t_idx]}"
        target_cache_vol_2="${CACHE_VOLS_2[$t_idx]}"
        t_idx=$((t_idx + 1))
        require_safe_json_str "$recorded_image" "builder_image"
        bin_a="$STAGE_ROOT/pass-out/${target}/pass-1/hgy"
        bin_b="$STAGE_ROOT/pass-out/${target}/pass-2/hgy"
        if [[ -L "$bin_a" || ! -f "$bin_a" || ! -s "$bin_a" ]]; then
            echo "error: pass 1 binary '$bin_a' is missing, empty, or symlinked" >&2
            exit 1
        fi
        sha_a="$(sha384_of_file "$bin_a")"
        sha_b=""
        if [[ "$SINGLE_PASS" -eq 0 ]]; then
            if [[ -L "$bin_b" || ! -f "$bin_b" || ! -s "$bin_b" ]]; then
                echo "error: pass 2 binary '$bin_b' is missing, empty, or symlinked" >&2
                exit 1
            fi
            sha_b="$(sha384_of_file "$bin_b")"
            if [[ "$sha_a" != "$sha_b" ]]; then
                echo "error: non-reproducible hgy build for $target! pass1=$sha_a pass2=$sha_b" >&2
                exit 1
            fi
            if [[ "$recorded_image" == "native" ]]; then
                echo "OK: reproducible hgy build verified across 2 independent native builds (target=$target, sha384=$sha_a)"
            else
                echo "OK: reproducible hgy build verified across 2 parallel container builds (target=$target, image=$recorded_image, sha384=$sha_a)"
                if [[ -n "$target_cache_key" ]]; then
                    hg_cache_mark_populated "$target_cache_vol_1"
                    hg_cache_mark_populated "$target_cache_vol_2"
                    hg_cache_write_proof "$target_cache_kind" "$target" "$target_cache_key" "$sha_a" "$target_cache_state_1" "$target_cache_state_2"
                fi
            fi
        elif [[ -n "$target_cache_key" ]]; then
            hg_cache_mark_populated "$target_cache_vol_1"
        fi

        pkg_dir="hgy-${VERSION}-${target}"
        pkg_root="$STAGE_ROOT/packaging/${target}"
        stage_dir="$pkg_root/$pkg_dir"
        rm -rf "$pkg_root"
        mkdir -p "$stage_dir"
        chmod 0755 "$stage_dir"
        cp "$bin_a" "$stage_dir/hgy"
        chmod 0755 "$stage_dir/hgy"
        if [[ -f "$OPEN_ROOT/SKILL.md" ]]; then
            cp "$OPEN_ROOT/SKILL.md" "$stage_dir/SKILL.md"
            chmod 0644 "$stage_dir/SKILL.md"
        fi
        cp "$RELEASE_PUBKEY_PATH" "$stage_dir/RELEASE_SIGNING_KEY.pub"
        chmod 0644 "$stage_dir/RELEASE_SIGNING_KEY.pub"

        archive_name="${pkg_dir}.tar.gz"
        "$GNU_TAR" \
            --format=gnu \
            --no-xattrs \
            --no-acls \
            --no-selinux \
            --sort=name \
            --mtime="@$SOURCE_DATE_EPOCH" \
            --owner=0 \
            --group=0 \
            --numeric-owner \
            -C "$pkg_root" \
            -cf - "$pkg_dir" \
            | gzip -n -9 > "$OUT_DIR/$archive_name"
        chmod 0644 "$OUT_DIR/$archive_name"
        if [[ "$SINGLE_PASS" -eq 0 ]]; then
            archive_sha384="$(sha384_of_file "$OUT_DIR/$archive_name")"
            RECEIPT_TMP="$(mktemp "$OUT_DIR/.hgy-${VERSION}-${target}.open-receipt.tmp.XXXXXX")"
            cat > "$RECEIPT_TMP" <<EOF
{
  "archive_name": "$archive_name",
  "archive_sha384": "$archive_sha384",
  "binary_pass1_sha384": "$sha_a",
  "binary_pass2_sha384": "$sha_b",
  "builder_image": "$recorded_image",
  "cargo_lock_sha256": "$CARGO_LOCK_SHA256",
  "clean_source_verified": $CLEAN_SOURCE_VERIFIED,
  "open_commit": "$OPEN_COMMIT",
  "reproducible_two_build_verified": true,
  "rust_toolchain": "$RUST_TOOLCHAIN",
  "source_date_epoch": $SOURCE_DATE_EPOCH,
  "target": "$target",
  "version": "$VERSION"
}
EOF
            chmod 0644 "$RECEIPT_TMP"
            mv -f "$RECEIPT_TMP" "$OUT_DIR/hgy-${VERSION}-${target}.open-receipt.json"
            RECEIPT_TMP=""
        fi
        BUILT_ARTIFACTS+=("$archive_name")
        echo "    wrote $OUT_DIR/$archive_name"
    done
    if [[ "$SINGLE_PASS" -eq 0 ]]; then
        CLI_REPRO_VERIFIED=true
    fi
else
    # Fail closed in assembly mode if any requested target archive is absent so we never
    # overwrite SHA384SUMS or print signing instructions for an incomplete release set.
    if [[ "$ALLOW_DEV_KEY" -eq 0 ]]; then
        if [[ -n "$(git -C "$OPEN_ROOT" status --porcelain)" ]]; then
            echo "error: refusing production --assets-only assembly from dirty checkout" >&2
            exit 1
        fi
        CLEAN_SOURCE_VERIFIED=true
    fi
    MISSING_TARGETS=()
    for target in "${REQUESTED_TARGETS[@]}"; do
        archive_name="hgy-${VERSION}-${target}.tar.gz"
        if [[ ! -f "$OUT_DIR/$archive_name" || -L "$OUT_DIR/$archive_name" ]]; then
            MISSING_TARGETS+=("$target")
        fi
    done
    if [[ "${#MISSING_TARGETS[@]}" -gt 0 ]]; then
        echo "error: --assets-only requires every requested archive in $OUT_DIR; missing target(s): ${MISSING_TARGETS[*]}" >&2
        exit 1
    fi
    all_receipts_verified=true
    for target in "${REQUESTED_TARGETS[@]}"; do
        receipt_path="$OUT_DIR/hgy-${VERSION}-${target}.open-receipt.json"
        if [[ "$ALLOW_DEV_KEY" -eq 0 || -e "$receipt_path" || -L "$receipt_path" ]]; then
            verify_target_open_receipt "$target"
        else
            verify_archive_and_extract_hgy_sha384 "$target" "$OUT_DIR/hgy-${VERSION}-${target}.tar.gz" >/dev/null || exit 1
            all_receipts_verified=false
        fi
    done
    CLI_REPRO_VERIFIED="$all_receipts_verified"
    echo "==> Assembling release assets and SHA384SUMS for version $VERSION in $OUT_DIR (${#REQUESTED_TARGETS[@]} target archive(s) verified, receipts_verified=$CLI_REPRO_VERIFIED)"
fi

# Publish the release public key that every archive embeds, so SHA384SUMS lists it and the
# signed manifest covers it. The PEM form is a release file only: `hgy upgrade` and install.sh
# refuse an archive with a member they don't know.
cp "$RELEASE_PUBKEY_PATH" "$OUT_DIR/RELEASE_SIGNING_KEY.pub"
cp "$RELEASE_PUBKEY_PEM_PATH" "$OUT_DIR/RELEASE_SIGNING_KEY.pub.pem"
chmod 0644 "$OUT_DIR/RELEASE_SIGNING_KEY.pub" "$OUT_DIR/RELEASE_SIGNING_KEY.pub.pem"
BUILT_ARTIFACTS+=("RELEASE_SIGNING_KEY.pub" "RELEASE_SIGNING_KEY.pub.pem")

if [[ -f "$OPEN_ROOT/SKILL.md" ]]; then
    cp "$OPEN_ROOT/SKILL.md" "$OUT_DIR/SKILL.md"
    chmod 0644 "$OUT_DIR/SKILL.md"
    BUILT_ARTIFACTS+=("SKILL.md")
fi

if [[ -f "$OPEN_ROOT/install.sh" ]]; then
    if ! grep -q '^HGY_VERSION="[^"]*"$' "$OPEN_ROOT/install.sh"; then
        echo "error: install.sh is missing expected HGY_VERSION=\"...\" stamp line" >&2
        exit 1
    fi
    INSTALLER_TMP="$(mktemp "$OUT_DIR/.install.sh.tmp.XXXXXX")"
    awk -v ver="$VERSION" '
        BEGIN { replaced = 0 }
        /^HGY_VERSION="[^"]*"$/ && replaced == 0 {
            printf "HGY_VERSION=\"%s\"\n", ver
            replaced = 1
            next
        }
        { print }
        END { if (replaced != 1) exit 1 }
    ' "$OPEN_ROOT/install.sh" > "$INSTALLER_TMP"
    chmod 0755 "$INSTALLER_TMP"
    mv -f "$INSTALLER_TMP" "$OUT_DIR/install.sh"
    INSTALLER_TMP=""
    BUILT_ARTIFACTS+=("install.sh")
    echo "    wrote $OUT_DIR/install.sh (version=$VERSION)"
fi

# Deterministic HGY-PROVENANCE.json once all requested targets are two-pass verified.
# Contains strictly open-source provenance (never root_commit or private metadata) and <= 65536 bytes.
EMITTED_PROVENANCE=0
if [[ "$CLI_REPRO_VERIFIED" == "true" ]]; then
    PUBKEY_FILE_SHA384="$(sha384_of_file "$OUT_DIR/RELEASE_SIGNING_KEY.pub")"
    SORTED_TARGETS=()
    while IFS= read -r st; do
        [[ -z "$st" ]] && continue
        SORTED_TARGETS+=("$st")
    done < <(printf '%s\n' "${REQUESTED_TARGETS[@]}" | LC_ALL=C sort -u)

    prov_clean="true"
    if [[ "$ALLOW_DEV_KEY" -eq 1 ]]; then
        prov_clean="false"
    fi
    common_epoch=""
    uniform_epoch=1
    for t in "${SORTED_TARGETS[@]}"; do
        rp="$OUT_DIR/hgy-${VERSION}-${t}.open-receipt.json"
        if [[ ! -f "$rp" || -L "$rp" ]]; then
            echo "error: missing open receipt '$rp' while writing HGY-PROVENANCE.json" >&2
            exit 1
        fi
        t_clean="$(receipt_bool_field "$rp" clean_source_verified)"
        t_epoch="$(receipt_int_field "$rp" source_date_epoch)"
        if [[ "$t_clean" != "true" ]]; then
            prov_clean="false"
        fi
        if [[ -z "$common_epoch" ]]; then
            common_epoch="$t_epoch"
        elif [[ "$common_epoch" != "$t_epoch" ]]; then
            uniform_epoch=0
        fi
    done

    PROV_TMP="$(mktemp "$OUT_DIR/.HGY-PROVENANCE.json.tmp.XXXXXX")"
    {
        printf '{\n'
        printf '  "cargo_lock_sha256": "%s",\n' "$CARGO_LOCK_SHA256"
        printf '  "clean_source_verified": %s,\n' "$prov_clean"
        printf '  "open_commit": "%s",\n' "$OPEN_COMMIT"
        printf '  "release_pubkey_sha384": "%s",\n' "$PUBKEY_FILE_SHA384"
        printf '  "reproducible_two_build_verified": true,\n'
        printf '  "repository": "https://github.com/avive/hgy",\n'
        printf '  "rust_toolchain": "%s",\n' "$RUST_TOOLCHAIN"
        printf '  "schema": "hgy-provenance-v1",\n'
        if [[ "$uniform_epoch" -eq 1 && -n "$common_epoch" ]]; then
            printf '  "source_date_epoch": %s,\n' "$common_epoch"
        fi
        printf '  "targets": {\n'
        first_t=1
        for t in "${SORTED_TARGETS[@]}"; do
            rp="$OUT_DIR/hgy-${VERSION}-${t}.open-receipt.json"
            t_arch="$(receipt_str_field "$rp" archive_name)"
            t_arch_sha="$(receipt_str_field "$rp" archive_sha384)"
            t_p1="$(receipt_str_field "$rp" binary_pass1_sha384)"
            t_p2="$(receipt_str_field "$rp" binary_pass2_sha384)"
            t_img="$(receipt_str_field "$rp" builder_image)"
            t_pub_img="$(sanitize_provenance_builder_image "$t_img")"
            t_clean="$(receipt_bool_field "$rp" clean_source_verified)"
            t_repro="$(receipt_bool_field "$rp" reproducible_two_build_verified)"
            t_tc="$(receipt_str_field "$rp" rust_toolchain)"
            t_epoch="$(receipt_int_field "$rp" source_date_epoch)"
            if [[ "$first_t" -eq 0 ]]; then
                printf ',\n'
            fi
            first_t=0
            printf '    "%s": {\n' "$t"
            printf '      "archive_name": "%s",\n' "$t_arch"
            printf '      "archive_sha384": "%s",\n' "$t_arch_sha"
            printf '      "binary_pass1_sha384": "%s",\n' "$t_p1"
            printf '      "binary_pass2_sha384": "%s",\n' "$t_p2"
            printf '      "builder_image": "%s",\n' "$t_pub_img"
            printf '      "clean_source_verified": %s,\n' "$t_clean"
            printf '      "reproducible_two_build_verified": %s,\n' "$t_repro"
            printf '      "rust_toolchain": "%s",\n' "$t_tc"
            printf '      "source_date_epoch": %s\n' "$t_epoch"
            printf '    }'
        done
        printf '\n  },\n'
        printf '  "version": "%s"\n' "$VERSION"
        printf '}\n'
    } > "$PROV_TMP"
    prov_bytes="$(wc -c < "$PROV_TMP" | tr -d '[:space:]')"
    if [[ ! "$prov_bytes" =~ ^[0-9]+$ || "$prov_bytes" -le 0 || "$prov_bytes" -gt 65536 ]]; then
        echo "error: generated HGY-PROVENANCE.json size ($prov_bytes bytes) out of 1..=65536 range" >&2
        exit 1
    fi
    chmod 0644 "$PROV_TMP"
    mv -f "$PROV_TMP" "$OUT_DIR/HGY-PROVENANCE.json"
    PROV_TMP=""
    BUILT_ARTIFACTS+=("HGY-PROVENANCE.json")
    EMITTED_PROVENANCE=1
    echo "    wrote $OUT_DIR/HGY-PROVENANCE.json ($prov_bytes bytes)"
elif [[ -e "$OUT_DIR/HGY-PROVENANCE.json" || -L "$OUT_DIR/HGY-PROVENANCE.json" ]]; then
    echo "error: refusing stale or unverified $OUT_DIR/HGY-PROVENANCE.json when reproducibility is not verified" >&2
    exit 1
fi

# Include strictly the explicitly requested & verified target archives for this exact VERSION
# (never sweep stray or stale same-version tarballs left over from an unrelated build).
HASH_ARTIFACTS=()
for target in "${REQUESTED_TARGETS[@]}"; do
    base_name="hgy-${VERSION}-${target}.tar.gz"
    if [[ -f "$OUT_DIR/$base_name" && ! -L "$OUT_DIR/$base_name" ]]; then
        HASH_ARTIFACTS+=("$base_name")
    fi
done
if [[ "$EMITTED_PROVENANCE" -eq 1 && -f "$OUT_DIR/HGY-PROVENANCE.json" && ! -L "$OUT_DIR/HGY-PROVENANCE.json" ]]; then
    HASH_ARTIFACTS+=("HGY-PROVENANCE.json")
fi
if [[ -f "$OUT_DIR/RELEASE_SIGNING_KEY.pub" && ! -L "$OUT_DIR/RELEASE_SIGNING_KEY.pub" ]]; then
    HASH_ARTIFACTS+=("RELEASE_SIGNING_KEY.pub")
fi
if [[ -f "$OUT_DIR/RELEASE_SIGNING_KEY.pub.pem" && ! -L "$OUT_DIR/RELEASE_SIGNING_KEY.pub.pem" ]]; then
    HASH_ARTIFACTS+=("RELEASE_SIGNING_KEY.pub.pem")
fi
if [[ -f "$OUT_DIR/SKILL.md" && ! -L "$OUT_DIR/SKILL.md" ]]; then
    HASH_ARTIFACTS+=("SKILL.md")
fi
if [[ -f "$OUT_DIR/install.sh" && ! -L "$OUT_DIR/install.sh" ]]; then
    HASH_ARTIFACTS+=("install.sh")
fi

if [[ "${#BUILT_ARTIFACTS[@]}" -eq 0 || "${#HASH_ARTIFACTS[@]}" -eq 0 ]]; then
    echo "error: no release artifacts were produced" >&2
    exit 1
fi

SUMS_TMP="$(mktemp "$OUT_DIR/.SHA384SUMS.tmp.XXXXXX")"
: > "$SUMS_TMP"
while IFS= read -r fname; do
    [[ -z "$fname" ]] && continue
    digest="$(sha384_of_file "$OUT_DIR/$fname")"
    printf '%s  %s\n' "$digest" "$fname" >> "$SUMS_TMP"
done < <(printf '%s\n' "${HASH_ARTIFACTS[@]}" | LC_ALL=C sort -u)

chmod 0644 "$SUMS_TMP"
mv -f "$SUMS_TMP" "$OUT_DIR/SHA384SUMS"
SUMS_TMP=""

echo ""
echo "==> Wrote deterministic SHA384SUMS to $OUT_DIR/SHA384SUMS:"
cat "$OUT_DIR/SHA384SUMS"
echo ""
if [[ "$ALLOW_DEV_KEY" -eq 1 || "$CLI_REPRO_VERIFIED" != "true" ]]; then
    echo "DRY-RUN ONLY (--allow-dev-key rehearsal, single-pass, or missing verified build receipts): do NOT sign or publish to production."
else
    echo "==> Reproducible hgy artifacts ready for offline ML-DSA-87 signing (version $VERSION, open_commit=$OPEN_COMMIT)."
    echo "==> Offline verification command for users and agents (once SHA384SUMS.mldsa87.sig is attached):"
    echo "    hgy verify-release --version $VERSION --sums $OUT_DIR/SHA384SUMS --sig $OUT_DIR/SHA384SUMS.mldsa87.sig"
fi
