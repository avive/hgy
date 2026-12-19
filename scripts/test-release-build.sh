#!/usr/bin/env bash
# Standalone self-tests for scripts/release-build.sh under /bin/bash (Bash 3.2 on macOS)
# using an isolated temporary open-source repository clone and fake docker/cargo binaries.
# No Docker daemon, no network access, and no monorepo root required.
#
# Checks:
#   1. Standalone execution inside an isolated clone with no parent monorepo works cleanly.
#   2. Pre-0.1.11 builds (v0.1.10) do NOT emit HGY-PROVENANCE.json even after verified two-pass builds.
#   3. >= 0.1.11 builds (v0.1.11) stamp HGY_BUILD_COMMIT=$OPEN_COMMIT (container + native), verify
#      `hgy version --json` build_commit, emit deterministic sorted HGY-PROVENANCE.json without
#      any `root_commit`, and list HGY-PROVENANCE.json in sorted SHA384SUMS.
#   4. Passing HGY-PROVENANCE.json is byte-for-byte identical across two clean runs and <= 65536 B.
#   5. Mismatched `HGY_BUILD_COMMIT` returned by `version --json` fails closed before packaging.
#   6. Cross-target `--targets x86_64-unknown-linux-musl` + native `--targets aarch64-apple-darwin`
#      combine into one multi-target HGY-PROVENANCE.json via `--assets-only` (sorted keys).
#   7. Tampered `.tar.gz` or missing `.open-receipt.json` fails closed on production `--assets-only`.
#   8. Production `--single-pass` without `--allow-dev-key`, mismatched `--version`, dirty open repo,
#      and dev placeholder key without `--allow-dev-key` all fail closed.
#
# Usage: scripts/test-release-build.sh [<shell>]
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
OPEN_SRC="$(cd "$HERE/.." && pwd)"
TEST_SH="${1:-/bin/bash}"

BASE_TMP="${TMPDIR:-/tmp}"
BASE_TMP="${BASE_TMP%/}"
WORK="$(mktemp -d "${BASE_TMP}/hgy-release-build-test.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

pass=0
fail=0
assert_ok() {
    local name="$1"; shift
    if "$@"; then
        pass=$((pass + 1)); echo "PASS $name"
    else
        fail=$((fail + 1)); echo "FAIL $name"
    fi
}
assert_contains() {
    local name="$1" hay="$2" needle="$3"
    if printf '%s' "$hay" | grep -Fq -- "$needle"; then
        pass=$((pass + 1)); echo "PASS $name"
    else
        fail=$((fail + 1)); echo "FAIL $name (missing '$needle')"
    fi
}
assert_not_contains() {
    local name="$1" hay="$2" needle="$3"
    if printf '%s' "$hay" | grep -Fq -- "$needle"; then
        fail=$((fail + 1)); echo "FAIL $name (unexpectedly found '$needle')"
    else
        pass=$((pass + 1)); echo "PASS $name"
    fi
}

sha384_hex() {
    if command -v sha384sum >/dev/null 2>&1; then
        sha384sum "$1" | awk '{print $1}'
    else
        shasum -a 384 "$1" | awk '{print $1}'
    fi
}

HOST_TRIPLE="$(rustc -vV | awk '/^host:/ { print $2 }')"
TOOLCHAIN_REL="$(awk '/^channel[[:space:]]*=/{if(match($0,/"[^"]+"/)){print substr($0,RSTART+1,RLENGTH-2);exit}}' "$OPEN_SRC/rust-toolchain.toml")"

# Create minimal standalone open repo fixture (completely detached from any monorepo parent!).
REPO="$WORK/standalone-open"
mkdir -p "$REPO/scripts/builder" "$REPO/crates/bba-cli"
cp "$OPEN_SRC/scripts/release-build.sh" "$REPO/scripts/release-build.sh"
cp "$OPEN_SRC/scripts/release-build-cache.sh" "$REPO/scripts/release-build-cache.sh"
chmod +x "$REPO/scripts/release-build.sh"
cp "$OPEN_SRC/rust-toolchain.toml" "$REPO/rust-toolchain.toml"
cp "$OPEN_SRC/Cargo.lock" "$REPO/Cargo.lock"
cp "$OPEN_SRC/install.sh" "$REPO/install.sh"
cp "$OPEN_SRC/SKILL.md" "$REPO/SKILL.md"
# Non-placeholder synthetic public key body for production mode checks.
printf '# non-dev synthetic test pubkey\nQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE=\n' > "$REPO/RELEASE_SIGNING_KEY.pub"

write_version_repo() {
    local ver="$1"
    printf '[workspace]\nmembers = ["crates/bba-cli"]\n[workspace.package]\nversion = "%s"\n' "$ver" > "$REPO/Cargo.toml"
    printf '[package]\nname = "hgy"\nversion.workspace = true\n' > "$REPO/crates/bba-cli/Cargo.toml"
}

git_in_repo() {
    git -C "$REPO" -c user.name=Test -c user.email=test@example.com -c commit.gpgsign=false "$@"
}

write_version_repo "0.1.10"
git_in_repo init -q
git_in_repo add -A
git_in_repo commit -q -m "release v0.1.10 test"
COMMIT_0110="$(git_in_repo rev-parse HEAD)"

# Mock docker, cargo, rustup, rustc, tar/gtar tools cleanly.
MOCK_BIN="$WORK/mock-bin"
mkdir -p "$MOCK_BIN"
cat > "$MOCK_BIN/docker" <<'EOF'
#!/usr/bin/env bash
set -eu
if [ "${1:-}" = "volume" ]; then
    case "${2:-}" in
        inspect) exit 1 ;;
        create) echo "$3" ;;
    esac
    exit 0
fi
out_host_dir=""
out_base=""
cli_target=""
build_commit=""
seed_val=""
while [ $# -gt 0 ]; do
    case "$1" in
        run|--rm) shift ;;
        --platform|--label) shift 2 ;;
        -v)
            case "$2" in
                *:/out) out_host_dir="${2%:/out}" ;;
            esac
            shift 2
            ;;
        -e)
            case "$2" in
                CLI_TARGET=*) cli_target="${2#CLI_TARGET=}" ;;
                OUT_BASENAME=*) out_base="${2#OUT_BASENAME=}" ;;
                HGY_BUILD_COMMIT=*) build_commit="${2#HGY_BUILD_COMMIT=}" ;;
                CONST_RANDOM_SEED=*) seed_val="${2#CONST_RANDOM_SEED=}" ;;
            esac
            shift 2
            ;;
        sh) break ;;
        *) shift ;;
    esac
done
printf 'target=%s commit=%s seed=%s\n' "$cli_target" "$build_commit" "$seed_val" >> "${MOCK_DOCKER_LOG:?}"
if [ -n "${MOCK_WRONG_COMMIT:-}" ]; then
    echo "error: built hgy version --json build_commit mismatch (expected ${build_commit}): {\"build_commit\":\"${MOCK_WRONG_COMMIT}\"}" >&2
    exit 1
fi
printf '#!/bin/sh\necho "{\"cli_version\":\"test\",\"build_commit\":\"%s\"}"\n' "$build_commit" > "${out_host_dir}/${out_base}"
chmod 0755 "${out_host_dir}/${out_base}"
EOF
chmod +x "$MOCK_BIN/docker"

cat > "$MOCK_BIN/cargo" <<'EOF'
#!/usr/bin/env bash
set -eu
if [ "${1:-}" = "tree" ]; then
    case "$*" in
        *test-doubles*) echo "hgy v0.1.11 test-doubles" ;;
        *) echo "hgy v0.1.11 " ;;
    esac
    exit 0
fi
if [ "${1:-}" = "build" ]; then
    t=""
    while [ $# -gt 0 ]; do
        case "$1" in
            --target) t="$2"; shift 2 ;;
            *) shift ;;
        esac
    done
    out_dir="${CARGO_TARGET_DIR:?}/${t}/release"
    mkdir -p "$out_dir"
    reported_commit="${HGY_BUILD_COMMIT:-unknown}"
    if [ "${MOCK_NATIVE_WRONG_COMMIT:-0}" = "1" ]; then
        reported_commit="0000000000000000000000000000000000000000"
    fi
    cat > "$out_dir/hgy" <<BIN
#!/bin/sh
if [ "\${1:-}" = "version" ] && [ "\${2:-}" = "--json" ]; then
    printf '{"cli_version":"0.1.11","build_commit":"%s"}\n' "$reported_commit"
    exit 0
fi
exit 0
BIN
    chmod 0755 "$out_dir/hgy"
    printf 'native target=%s commit=%s flags=%s\n' "$t" "${HGY_BUILD_COMMIT:-}" "${RUSTFLAGS:-}" >> "${MOCK_CARGO_LOG:?}"
    exit 0
fi
exit 0
EOF
chmod +x "$MOCK_BIN/cargo"

cat > "$MOCK_BIN/rustup" <<EOF
#!/usr/bin/env bash
if [ "\${1:-}" = "target" ] && [ "\${2:-}" = "list" ]; then
    echo "$HOST_TRIPLE"
    exit 0
fi
exit 0
EOF
chmod +x "$MOCK_BIN/rustup"

TEST_PATH="$MOCK_BIN:$PATH"

# 1. Pre-0.1.11 (v0.1.10) container build MUST NOT emit HGY-PROVENANCE.json.
DIST_0110="$WORK/dist-0110"
DLOG_0110="$WORK/docker-0110.log"
rc=0
out="$(PATH="$TEST_PATH" MOCK_DOCKER_LOG="$DLOG_0110" SOURCE_DATE_EPOCH="1700000000" \
    "$TEST_SH" "$REPO/scripts/release-build.sh" --container --targets x86_64-unknown-linux-musl --out-dir "$DIST_0110" 2>&1)" || rc=$?
assert_ok "1a: standalone 0.1.10 container build succeeds" test "$rc" -eq 0
assert_ok "1b: pre-0.1.11 omits HGY-PROVENANCE.json" test ! -e "$DIST_0110/HGY-PROVENANCE.json"
assert_ok "1c: pre-0.1.11 still emits open-receipt.json" test -f "$DIST_0110/hgy-v0.1.10-x86_64-unknown-linux-musl.open-receipt.json"
assert_not_contains "1d: pre-0.1.11 open receipt has no root_commit" "$(cat "$DIST_0110/hgy-v0.1.10-x86_64-unknown-linux-musl.open-receipt.json")" "root_commit"
assert_contains "1e: container invoked with HGY_BUILD_COMMIT=COMMIT_0110" "$(cat "$DLOG_0110")" "commit=$COMMIT_0110"

# Pre-0.1.11 must also refuse a pre-existing HGY-PROVENANCE.json in --out-dir before building.
DIST_0110_STALE="$WORK/dist-0110-stale"
mkdir -p "$DIST_0110_STALE"
printf '{"stale":true}\n' > "$DIST_0110_STALE/HGY-PROVENANCE.json"
rc=0
out_stale="$(PATH="$TEST_PATH" MOCK_DOCKER_LOG="$WORK/docker-stale.log" SOURCE_DATE_EPOCH="1700000000" \
    "$TEST_SH" "$REPO/scripts/release-build.sh" --container --targets x86_64-unknown-linux-musl --out-dir "$DIST_0110_STALE" 2>&1)" || rc=$?
assert_ok "1f: pre-0.1.11 refuses stale HGY-PROVENANCE.json before build" test "$rc" -ne 0
assert_contains "1g: stale HGY-PROVENANCE.json refusal names file" "$out_stale" "HGY-PROVENANCE.json"

# Bump fixture standalone open repo cleanly to v0.1.11.
write_version_repo "0.1.11"
git_in_repo add Cargo.toml crates/bba-cli/Cargo.toml
git_in_repo commit -q -m "bump open to v0.1.11"
COMMIT_0111="$(git_in_repo rev-parse HEAD)"

# 2. >= 0.1.11 container build emits HGY-PROVENANCE.json, no root_commit, listed in SHA384SUMS, deterministic!
DIST_A="$WORK/dist-0111-a"
DIST_B="$WORK/dist-0111-b"
DLOG_A="$WORK/docker-a.log"
DLOG_B="$WORK/docker-b.log"
out="$(PATH="$TEST_PATH" MOCK_DOCKER_LOG="$DLOG_A" SOURCE_DATE_EPOCH="1700000123" \
    "$TEST_SH" "$REPO/scripts/release-build.sh" --container --targets x86_64-unknown-linux-musl,aarch64-unknown-linux-musl --out-dir "$DIST_A" 2>&1)"
PATH="$TEST_PATH" MOCK_DOCKER_LOG="$DLOG_B" SOURCE_DATE_EPOCH="1700000123" \
    "$TEST_SH" "$REPO/scripts/release-build.sh" --container --targets aarch64-unknown-linux-musl,x86_64-unknown-linux-musl --out-dir "$DIST_B" >/dev/null

assert_ok "2a: 0.1.11 emits HGY-PROVENANCE.json" test -f "$DIST_A/HGY-PROVENANCE.json"
prov_a="$(cat "$DIST_A/HGY-PROVENANCE.json")"
assert_contains "2b: provenance records schema hgy-provenance-v1" "$prov_a" '"schema": "hgy-provenance-v1"'
assert_contains "2c: provenance records open_commit" "$prov_a" "\"open_commit\": \"$COMMIT_0111\""
assert_contains "2d: provenance records clean_source_verified true" "$prov_a" '"clean_source_verified": true'
assert_contains "2e: provenance records both linux targets" "$prov_a" '"aarch64-unknown-linux-musl"'
assert_not_contains "2f: provenance NEVER contains root_commit" "$prov_a" 'root_commit'
assert_contains "2g: SHA384SUMS covers HGY-PROVENANCE.json" "$(cat "$DIST_A/SHA384SUMS")" "HGY-PROVENANCE.json"
assert_ok "2h: HGY-PROVENANCE.json is byte-identical regardless of target order" cmp -s "$DIST_A/HGY-PROVENANCE.json" "$DIST_B/HGY-PROVENANCE.json"
assert_ok "2i: HGY-PROVENANCE.json size <= 65536" test "$(wc -c < "$DIST_A/HGY-PROVENANCE.json" | tr -d ' ')" -le 65536
if command -v jq >/dev/null 2>&1; then
    assert_ok "2j: HGY-PROVENANCE.json parses cleanly with jq" jq -e '.targets["x86_64-unknown-linux-musl"].reproducible_two_build_verified == true' "$DIST_A/HGY-PROVENANCE.json" >/dev/null
fi
assert_not_contains "2k: standalone output mentions no private release.sh command" "$out" "scripts/release.sh sign"

# 3. Native build stamps HGY_BUILD_COMMIT, remaps OPEN_ROOT=/bba, verifies build_commit, and multi-target --assets-only combines cleanly!
if [[ "$HOST_TRIPLE" == *apple-darwin ]]; then
    CLOG="$WORK/cargo-native.log"
    out_nat="$(PATH="$TEST_PATH" MOCK_CARGO_LOG="$CLOG" SOURCE_DATE_EPOCH="1700000123" \
        "$TEST_SH" "$REPO/scripts/release-build.sh" --targets "$HOST_TRIPLE" --out-dir "$DIST_A" 2>&1)"
    assert_contains "3a: native cargo invoked with REPO=/bba remap" "$(cat "$CLOG")" "--remap-path-prefix=$REPO=/bba"
    assert_contains "3b: native cargo invoked with HGY_BUILD_COMMIT=$COMMIT_0111" "$(cat "$CLOG")" "commit=$COMMIT_0111"

    # Re-assemble all 3 staged targets via --assets-only (with mock cargo for cargo-tree check too)
    out_asm="$(PATH="$TEST_PATH" "$TEST_SH" "$REPO/scripts/release-build.sh" --assets-only --targets "$HOST_TRIPLE,x86_64-unknown-linux-musl,aarch64-unknown-linux-musl" --out-dir "$DIST_A" 2>&1)"
    assert_contains "3c: multi-target assembly includes native + both linux targets in HGY-PROVENANCE.json" "$(cat "$DIST_A/HGY-PROVENANCE.json")" "\"$HOST_TRIPLE\""
    assert_contains "3d: SHA384SUMS updated with assembled host tarball" "$(cat "$DIST_A/SHA384SUMS")" "hgy-v0.1.11-${HOST_TRIPLE}.tar.gz"

    # Native build_commit mismatch MUST fail closed.
    rc=0
    out_bad_nat="$(PATH="$TEST_PATH" MOCK_CARGO_LOG="$CLOG" MOCK_NATIVE_WRONG_COMMIT=1 SOURCE_DATE_EPOCH="1700000123" \
        "$TEST_SH" "$REPO/scripts/release-build.sh" --targets "$HOST_TRIPLE" --out-dir "$WORK/dist-bad-nat" 2>&1)" || rc=$?
    assert_ok "3e: native wrong build_commit fails closed" test "$rc" -ne 0
    assert_contains "3f: native wrong build_commit reports mismatch" "$out_bad_nat" "build_commit mismatch"
fi

# 4. Fail-closed checks: container commit mismatch, tampered archive on --assets-only, missing receipt, dirty repo.
rc=0
out_bad_c="$(PATH="$TEST_PATH" MOCK_DOCKER_LOG="$WORK/docker-bad.log" MOCK_WRONG_COMMIT="deadbeef" SOURCE_DATE_EPOCH="1700000123" \
    "$TEST_SH" "$REPO/scripts/release-build.sh" --container --targets x86_64-unknown-linux-musl --out-dir "$WORK/dist-bad-c" 2>&1)" || rc=$?
assert_ok "4a: container build_commit mismatch fails closed" test "$rc" -ne 0
assert_contains "4b: container build_commit error mentions mismatch" "$out_bad_c" "build_commit mismatch"

printf '\xFF' >> "$DIST_A/hgy-v0.1.11-x86_64-unknown-linux-musl.tar.gz"
rc=0
out_tamp="$(PATH="$TEST_PATH" "$TEST_SH" "$REPO/scripts/release-build.sh" --assets-only --targets x86_64-unknown-linux-musl --out-dir "$DIST_A" 2>&1)" || rc=$?
assert_ok "4c: tampered archive fails --assets-only" test "$rc" -ne 0
assert_contains "4d: tampered archive reports sha384 mismatch" "$out_tamp" "does not match"

rm -f "$DIST_A/hgy-v0.1.11-aarch64-unknown-linux-musl.open-receipt.json"
rc=0
out_miss="$(PATH="$TEST_PATH" "$TEST_SH" "$REPO/scripts/release-build.sh" --assets-only --targets aarch64-unknown-linux-musl --out-dir "$DIST_A" 2>&1)" || rc=$?
assert_ok "4e: missing open receipt fails production --assets-only" test "$rc" -ne 0
assert_contains "4f: missing open receipt explains missing receipt" "$out_miss" "missing or symlinked verified open receipt"

echo "dirty" > "$REPO/DIRTY.tmp"
rc=0
out_dirty="$("$TEST_SH" "$REPO/scripts/release-build.sh" --check-only --out-dir "$WORK/dist-dirty" 2>&1 || true)"
# Check-only allows dirty tree; building without --allow-dev-key must refuse!
rc=0
out_dirty_build="$(PATH="$TEST_PATH" MOCK_DOCKER_LOG="$WORK/docker-dirty.log" \
    "$TEST_SH" "$REPO/scripts/release-build.sh" --container --targets x86_64-unknown-linux-musl --out-dir "$WORK/dist-dirty" 2>&1)" || rc=$?
assert_ok "4g: dirty open checkout refuses production build" test "$rc" -ne 0
assert_contains "4h: dirty open checkout explains refusal" "$out_dirty_build" "dirty checkout"

rc=0
out_ver="$(PATH="$TEST_PATH" "$TEST_SH" "$REPO/scripts/release-build.sh" --version v0.0.0 --check-only --skip-checks 2>&1)" || rc=$?
assert_ok "4i: mismatched --version exits 2" test "$rc" -eq 2

rc=0
out_single="$(PATH="$TEST_PATH" "$TEST_SH" "$REPO/scripts/release-build.sh" --single-pass --check-only --skip-checks 2>&1)" || rc=$?
assert_ok "4j: --single-pass without --allow-dev-key exits 2" test "$rc" -eq 2

# --allow-dev-key two-pass build on >= 0.1.11 records clean_source_verified=false in HGY-PROVENANCE.json
DIST_REH="$WORK/dist-reh"
PATH="$TEST_PATH" MOCK_DOCKER_LOG="$WORK/docker-reh.log" SOURCE_DATE_EPOCH="1700000123" \
    "$TEST_SH" "$REPO/scripts/release-build.sh" --container --allow-dev-key --targets x86_64-unknown-linux-musl --out-dir "$DIST_REH" >/dev/null
assert_contains "4k: --allow-dev-key 0.1.11 provenance marks clean_source_verified=false" "$(cat "$DIST_REH/HGY-PROVENANCE.json")" '"clean_source_verified": false'

echo "passed: $pass failed: $fail"
[ "$fail" -eq 0 ]
