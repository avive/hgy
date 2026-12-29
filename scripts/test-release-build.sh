#!/usr/bin/env bash
# Standalone self-tests for scripts/release-build.sh under /bin/bash (Bash 3.2 on macOS)
# using an isolated temporary open-source repository clone and fake docker/cargo binaries.
# No Docker daemon, no network access, and no monorepo root required.
#
# Checks:
#   1. Standalone execution inside an isolated clone with no parent monorepo works cleanly.
#   2. Container builds stamp HGY_BUILD_COMMIT=$OPEN_COMMIT (container + native), verify
#      `hgy version --json` build_commit, emit per-target open build receipts without `root_commit`,
#      emit deterministic sorted HGY-PROVENANCE.json without `root_commit`, and list
#      HGY-PROVENANCE.json in sorted SHA384SUMS.
#   3. Passing HGY-PROVENANCE.json is byte-for-byte identical across two clean runs and <= 65536 B.
#   4. Mismatched `HGY_BUILD_COMMIT` returned by `version --json` fails closed before packaging.
#   5. Cross-target `--targets x86_64-unknown-linux-musl` + native `--targets aarch64-apple-darwin`
#      combine into one multi-target HGY-PROVENANCE.json via `--assets-only` (sorted keys).
#   6. Tampered `.tar.gz`, missing `.open-receipt.json`, or mismatched `Cargo.lock` SHA-256 fails
#      closed on production `--assets-only`.
#   7. Production `--single-pass` without `--allow-dev-key`, `--single-pass --allow-dev-key` with
#      stale `HGY-PROVENANCE.json`, mismatched `--version`, dirty open repo, and dev placeholder key
#      without `--allow-dev-key` all fail closed.
#   8. Two container passes run at the same time, or four when Docker has the memory, and all of
#      them run. Both native passes of a target run at the same time.
#   9. The first failed pass stops the container and the native builds that still run, starts no
#      waiting pass, and is named in the last line.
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
# The build caches' markers and proofs: never the ones of this machine's real release builds.
export HG_BUILD_CACHE_DIR="$WORK/build-cache"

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

sha256_hex() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    else
        shasum -a 256 "$1" | awk '{print $1}'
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
synthetic_key() { head -c 2592 /dev/zero | tr '\0' "$1"; }
write_key_pem() {
    echo "-----BEGIN PUBLIC KEY-----"
    { printf '\060\202\012\062\060\013\006\011\140\206\110\001\145\003\004\003\023\003\202\012\041\000'; synthetic_key "$1"; } | openssl base64
    echo "-----END PUBLIC KEY-----"
}
{ echo '# non-dev synthetic test pubkey'; synthetic_key A | openssl base64; } > "$REPO/RELEASE_SIGNING_KEY.pub"
write_key_pem A > "$REPO/RELEASE_SIGNING_KEY.pub.pem"

write_version_repo() {
    local ver="$1"
    printf '[workspace]\nmembers = ["crates/bba-cli"]\n[workspace.package]\nversion = "%s"\n' "$ver" > "$REPO/Cargo.toml"
    printf '[package]\nname = "hgy"\nversion.workspace = true\n' > "$REPO/crates/bba-cli/Cargo.toml"
}

git_in_repo() {
    git -C "$REPO" -c user.name=Test -c user.email=test@example.com -c commit.gpgsign=false "$@"
}

write_version_repo "0.1.18"
git_in_repo init -q
git_in_repo add -A
git_in_repo commit -q -m "release v0.1.18 test"
COMMIT_0118="$(git_in_repo rev-parse HEAD)"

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
if [ "${1:-}" = "kill" ]; then
    : > "${MOCK_HOLD_DIR:?}/killed.$2"
    exit 0
fi
if [ "${1:-}" = "info" ]; then
    # What Docker Desktop reports when it is set to 16 GB.
    echo "${MOCK_DOCKER_MEMORY:-16744968192}"
    exit 0
fi
cid_file=""
out_host_dir=""
out_base=""
cli_target=""
build_commit=""
seed_val=""
while [ $# -gt 0 ]; do
    case "$1" in
        run|--rm) shift ;;
        --platform|--label) shift 2 ;;
        --cidfile) cid_file="$2"; shift 2 ;;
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
printf 'target=%s commit=%s seed=%s out_dir=%s out_base=%s\n' "$cli_target" "$build_commit" "$seed_val" "$out_host_dir" "$out_base" >> "${MOCK_DOCKER_LOG:?}"
if [ -n "${MOCK_COUNT_DIR:-}" ]; then
    # Stay long enough that passes started together are seen together.
    : > "$MOCK_COUNT_DIR/running.$$"
    sleep 1
    ls "$MOCK_COUNT_DIR" | grep -c '^running' >> "$MOCK_COUNT_DIR/counts"
    sleep 1
    rm -f "$MOCK_COUNT_DIR/running.$$"
fi
if [ -n "${MOCK_HOLD_DIR:-}" ]; then
    cid="cid-${cli_target}-${out_host_dir##*/}"
    printf '%s' "$cid" > "$cid_file"
    tries=0
    case "$out_host_dir" in
        */pass-1)
            # Fail only when everything that has to be stopped is running.
            until [ -e "$MOCK_HOLD_DIR/held" ] && { [ "${MOCK_NATIVE_HOLD:-0}" = "0" ] || [ "$(ls "$MOCK_HOLD_DIR" | grep -c '^native-pid')" = "2" ]; }; do
                tries=$((tries + 1)); [ "$tries" -lt 300 ] || exit 99
                sleep 0.1
            done
            echo "error: simulated compiler killed by signal 9" >&2
            exit 101
            ;;
        *)
            : > "$MOCK_HOLD_DIR/held"
            until [ -e "$MOCK_HOLD_DIR/killed.$cid" ]; do
                tries=$((tries + 1)); [ "$tries" -lt 300 ] || exit 98
                sleep 0.1
            done
            exit 137
            ;;
    esac
fi
if [ "${MOCK_ASSERT_ISOLATED_OUT:-0}" = "1" ]; then
    if [ -e "${out_host_dir}/poison-sibling" ]; then
        echo "error: shared /out detected across container invocations (${out_host_dir})" >&2
        exit 1
    fi
    touch "${out_host_dir}/poison-sibling"
fi
if [ -n "${MOCK_WRONG_COMMIT:-}" ]; then
    echo "error: built hgy version --json build_commit mismatch (expected ${build_commit}): {\"build_commit\":\"${MOCK_WRONG_COMMIT}\"}" >&2
    exit 1
fi
if [ "${MOCK_SYMLINK_OUT:-0}" = "1" ]; then
    ln -s /etc/hosts "${out_host_dir}/${out_base}"
    exit 0
fi
payload_tag="deterministic"
if [ "${MOCK_DIVERGE_PASS2:-0}" = "1" ]; then
    case "$out_host_dir" in
        */pass-2) payload_tag="divergent-pass2" ;;
    esac
fi
printf '#!/bin/sh\necho "{\"cli_version\":\"test\",\"build_commit\":\"%s\",\"tag\":\"%s\"}"\n' "$build_commit" "$payload_tag" > "${out_host_dir}/${out_base}"
chmod 0755 "${out_host_dir}/${out_base}"
EOF
chmod +x "$MOCK_BIN/docker"

cat > "$MOCK_BIN/cargo" <<'EOF'
#!/usr/bin/env bash
set -eu
if [ "${1:-}" = "tree" ]; then
    case "$*" in
        *test-doubles*) echo "hgy v0.1.18 test-doubles" ;;
        *) echo "hgy v0.1.18 " ;;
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
    if [ "${MOCK_NATIVE_HOLD:-0}" = "1" ]; then
        # A compiler below cargo that would run on for a minute.
        sleep 60 &
        : > "${MOCK_HOLD_DIR:?}/native-pid.$!"
        wait
    fi
    if [ -n "${MOCK_COUNT_DIR:-}" ]; then
        : > "$MOCK_COUNT_DIR/native.$$"
        sleep 1
        ls "$MOCK_COUNT_DIR" | grep -c '^native\.' >> "$MOCK_COUNT_DIR/native-counts"
        sleep 1
        rm -f "$MOCK_COUNT_DIR/native.$$"
    fi
    out_dir="${CARGO_TARGET_DIR:?}/${t}/release"
    mkdir -p "$out_dir"
    reported_commit="${HGY_BUILD_COMMIT:-unknown}"
    if [ "${MOCK_NATIVE_WRONG_COMMIT:-0}" = "1" ]; then
        reported_commit="0000000000000000000000000000000000000000"
    fi
    cat > "$out_dir/hgy" <<BIN
#!/bin/sh
if [ "\${1:-}" = "version" ] && [ "\${2:-}" = "--json" ]; then
    printf '{"cli_version":"0.1.18","build_commit":"%s"}\n' "$reported_commit"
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

# 1-2. Standalone container build stamps HGY_BUILD_COMMIT=$OPEN_COMMIT, emits open receipts without
#      root_commit, emits deterministic HGY-PROVENANCE.json (no root_commit), and lists it in SHA384SUMS.
DIST_A="$WORK/dist-0118-a"
DIST_B="$WORK/dist-0118-b"
DLOG_A="$WORK/docker-a.log"
DLOG_B="$WORK/docker-b.log"
out="$(PATH="$TEST_PATH" MOCK_DOCKER_LOG="$DLOG_A" SOURCE_DATE_EPOCH="1700000123" \
    "$TEST_SH" "$REPO/scripts/release-build.sh" --container --targets x86_64-unknown-linux-musl,aarch64-unknown-linux-musl --out-dir "$DIST_A" 2>&1)"
PATH="$TEST_PATH" MOCK_DOCKER_LOG="$DLOG_B" SOURCE_DATE_EPOCH="1700000123" \
    "$TEST_SH" "$REPO/scripts/release-build.sh" --container --targets aarch64-unknown-linux-musl,x86_64-unknown-linux-musl --out-dir "$DIST_B" >/dev/null

assert_ok "1c: emits per-target open-receipt.json" test -f "$DIST_A/hgy-v0.1.18-x86_64-unknown-linux-musl.open-receipt.json"
assert_not_contains "1d: open receipt has no root_commit" "$(cat "$DIST_A/hgy-v0.1.18-x86_64-unknown-linux-musl.open-receipt.json")" "root_commit"
assert_contains "1e: container invoked with HGY_BUILD_COMMIT=COMMIT_0118" "$(cat "$DLOG_A")" "commit=$COMMIT_0118"
assert_ok "2a: emits HGY-PROVENANCE.json" test -f "$DIST_A/HGY-PROVENANCE.json"
prov_a="$(cat "$DIST_A/HGY-PROVENANCE.json")"
expected_lock_sha256="$(sha256_hex "$REPO/Cargo.lock")"
prov_a_sha384="$(sha384_hex "$DIST_A/HGY-PROVENANCE.json")"
assert_contains "2b: provenance records schema hgy-provenance-v1" "$prov_a" '"schema": "hgy-provenance-v1"'
assert_contains "2c: provenance records open_commit" "$prov_a" "\"open_commit\": \"$COMMIT_0118\""
assert_contains "2c2: provenance records exact full Cargo.lock sha256" "$prov_a" "\"cargo_lock_sha256\": \"$expected_lock_sha256\""
assert_contains "2d: provenance records clean_source_verified true" "$prov_a" '"clean_source_verified": true'
assert_contains "2e: provenance records both linux targets" "$prov_a" '"aarch64-unknown-linux-musl"'
assert_not_contains "2f: provenance NEVER contains root_commit" "$prov_a" 'root_commit'
assert_not_contains "2f2: provenance NEVER leaks local workspace or HOME paths" "$prov_a" "$WORK"
assert_not_contains "2f3: provenance NEVER leaks user home directory" "$prov_a" "$HOME"
assert_not_contains "2f4: provenance NEVER leaks private bba-server name" "$prov_a" 'bba-server'
assert_ok "2g: SHA384SUMS carries exact computed SHA-384 entry for HGY-PROVENANCE.json" \
    grep -Fxq "${prov_a_sha384}  HGY-PROVENANCE.json" "$DIST_A/SHA384SUMS"
assert_ok "2h: HGY-PROVENANCE.json is byte-identical regardless of target order" cmp -s "$DIST_A/HGY-PROVENANCE.json" "$DIST_B/HGY-PROVENANCE.json"
assert_ok "2i: HGY-PROVENANCE.json size <= 65536" test "$(wc -c < "$DIST_A/HGY-PROVENANCE.json" | tr -d ' ')" -le 65536
if command -v jq >/dev/null 2>&1; then
    assert_ok "2j: HGY-PROVENANCE.json parses cleanly with jq" jq -e '.targets["x86_64-unknown-linux-musl"].reproducible_two_build_verified == true' "$DIST_A/HGY-PROVENANCE.json" >/dev/null
fi
assert_ok "2j2: the key as a standard PEM is a release file with the committed bytes" \
    cmp -s "$REPO/RELEASE_SIGNING_KEY.pub.pem" "$DIST_A/RELEASE_SIGNING_KEY.pub.pem"
assert_ok "2j3: SHA384SUMS lists the PEM key file with its SHA-384" \
    grep -Fxq "$(sha384_hex "$DIST_A/RELEASE_SIGNING_KEY.pub.pem")  RELEASE_SIGNING_KEY.pub.pem" "$DIST_A/SHA384SUMS"
assert_not_contains "2j4: the archives don't hold the PEM key file (released clients refuse an unknown member)" \
    "$(tar -tzf "$DIST_A/hgy-v0.1.18-x86_64-unknown-linux-musl.tar.gz")" "RELEASE_SIGNING_KEY.pub.pem"
assert_not_contains "2k: standalone output mentions no private release.sh command" "$out" "scripts/release.sh sign"

# 2l-2o: HIGH 1 isolation checks on DLOG_A (4 distinct /out dirs, uniform OUT_BASENAME=hgy, no sibling contamination)
distinct_out_dirs="$(awk -F'out_dir=' '{print $2}' "$DLOG_A" | awk '{print $1}' | sort -u | wc -l | tr -d ' ')"
assert_ok "2l: each container invocation mounts its own isolated /out host directory (4 of 4)" test "$distinct_out_dirs" = "4"
assert_ok "2m: container passes mount .../pass-out/<target>/pass-<1|2> and identical OUT_BASENAME=hgy" \
    bash -c 'grep -q "out_base=hgy$" "$1" && [ "$(grep -c "/pass-out/.*/pass-[12]" "$1")" = "4" ]' _ "$DLOG_A"
rc=0
PATH="$TEST_PATH" MOCK_DOCKER_LOG="$WORK/docker-iso.log" MOCK_ASSERT_ISOLATED_OUT=1 SOURCE_DATE_EPOCH="1700000123" \
    "$TEST_SH" "$REPO/scripts/release-build.sh" --container --targets x86_64-unknown-linux-musl,aarch64-unknown-linux-musl --out-dir "$WORK/dist-iso" >/dev/null 2>&1 || rc=$?
assert_ok "2n: sibling /out poison test proves pass-1 cannot see or clobber pass-2 /out" test "$rc" -eq 0
rc=0
out_div="$(PATH="$TEST_PATH" MOCK_DOCKER_LOG="$WORK/docker-div.log" MOCK_DIVERGE_PASS2=1 SOURCE_DATE_EPOCH="1700000123" \
    "$TEST_SH" "$REPO/scripts/release-build.sh" --container --targets x86_64-unknown-linux-musl --out-dir "$WORK/dist-div" 2>&1)" || rc=$?
assert_ok "2o: divergent pass-2 fails closed despite uniform OUT_BASENAME=hgy" test "$rc" -ne 0
assert_contains "2p: divergent pass-2 reports non-reproducible build" "$out_div" "non-reproducible hgy build"
rc=0
out_sym="$(PATH="$TEST_PATH" MOCK_DOCKER_LOG="$WORK/docker-sym.log" MOCK_SYMLINK_OUT=1 SOURCE_DATE_EPOCH="1700000123" \
    "$TEST_SH" "$REPO/scripts/release-build.sh" --container --targets x86_64-unknown-linux-musl --out-dir "$WORK/dist-sym" 2>&1)" || rc=$?
assert_ok "2q: container writing symlink at /out/hgy fails closed" test "$rc" -ne 0
assert_contains "2r: symlink /out/hgy reports missing or symlinked binary" "$out_sym" "missing, empty, or symlinked"

# 3. Native build stamps HGY_BUILD_COMMIT, remaps OPEN_ROOT=/bba, verifies build_commit, and multi-target --assets-only combines cleanly!
if [[ "$HOST_TRIPLE" == *apple-darwin ]]; then
    CLOG="$WORK/cargo-native.log"
    out_nat="$(PATH="$TEST_PATH" MOCK_CARGO_LOG="$CLOG" SOURCE_DATE_EPOCH="1700000123" \
        "$TEST_SH" "$REPO/scripts/release-build.sh" --targets "$HOST_TRIPLE" --out-dir "$DIST_A" 2>&1)"
    assert_contains "3a: native cargo invoked with REPO=/bba remap" "$(cat "$CLOG")" "--remap-path-prefix=$REPO=/bba"
    assert_contains "3b: native cargo invoked with HGY_BUILD_COMMIT=$COMMIT_0118" "$(cat "$CLOG")" "commit=$COMMIT_0118"

    # Re-assemble all 3 staged targets via --assets-only (with mock cargo for cargo-tree check too)
    out_asm="$(PATH="$TEST_PATH" "$TEST_SH" "$REPO/scripts/release-build.sh" --assets-only --targets "$HOST_TRIPLE,x86_64-unknown-linux-musl,aarch64-unknown-linux-musl" --out-dir "$DIST_A" 2>&1)"
    assert_contains "3c: multi-target assembly includes native + both linux targets in HGY-PROVENANCE.json" "$(cat "$DIST_A/HGY-PROVENANCE.json")" "\"$HOST_TRIPLE\""
    assert_contains "3d: SHA384SUMS updated with assembled host tarball" "$(cat "$DIST_A/SHA384SUMS")" "hgy-v0.1.18-${HOST_TRIPLE}.tar.gz"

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

printf '\xFF' >> "$DIST_A/hgy-v0.1.18-x86_64-unknown-linux-musl.tar.gz"
rc=0
out_tamp="$(PATH="$TEST_PATH" "$TEST_SH" "$REPO/scripts/release-build.sh" --assets-only --targets x86_64-unknown-linux-musl --out-dir "$DIST_A" 2>&1)" || rc=$?
assert_ok "4c: tampered archive fails --assets-only" test "$rc" -ne 0
assert_contains "4d: tampered archive reports sha384 mismatch" "$out_tamp" "does not match"

rm -f "$DIST_A/hgy-v0.1.18-aarch64-unknown-linux-musl.open-receipt.json"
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

# Both key files must hold one key: another key or a missing PEM stops the build before it packages.
cp "$REPO/RELEASE_SIGNING_KEY.pub.pem" "$WORK/key.pem.good"
write_key_pem B > "$REPO/RELEASE_SIGNING_KEY.pub.pem"
rc=0
out_other_key="$(PATH="$TEST_PATH" "$TEST_SH" "$REPO/scripts/release-build.sh" --check-only --skip-checks --allow-dev-key 2>&1)" || rc=$?
assert_ok "4n: a PEM with another key stops the build" test "$rc" -ne 0
assert_contains "4o: the refusal names the PEM key file" "$out_other_key" "RELEASE_SIGNING_KEY.pub.pem"
mv "$REPO/RELEASE_SIGNING_KEY.pub.pem" "$WORK/key.pem.other"
rc=0
PATH="$TEST_PATH" "$TEST_SH" "$REPO/scripts/release-build.sh" --check-only --skip-checks --allow-dev-key >/dev/null 2>&1 || rc=$?
assert_ok "4p: a missing PEM stops the build" test "$rc" -ne 0
cp "$WORK/key.pem.good" "$REPO/RELEASE_SIGNING_KEY.pub.pem"

# --allow-dev-key two-pass build records clean_source_verified=false in HGY-PROVENANCE.json
DIST_REH="$WORK/dist-reh"
PATH="$TEST_PATH" MOCK_DOCKER_LOG="$WORK/docker-reh.log" SOURCE_DATE_EPOCH="1700000123" \
    "$TEST_SH" "$REPO/scripts/release-build.sh" --container --allow-dev-key --targets x86_64-unknown-linux-musl --out-dir "$DIST_REH" >/dev/null
assert_contains "4k: --allow-dev-key provenance marks clean_source_verified=false" "$(cat "$DIST_REH/HGY-PROVENANCE.json")" '"clean_source_verified": false'

# --single-pass --allow-dev-key refuses pre-existing stale HGY-PROVENANCE.json.
DIST_SP_STALE="$WORK/dist-sp-stale"
mkdir -p "$DIST_SP_STALE"
printf '{"stale":true}\n' > "$DIST_SP_STALE/HGY-PROVENANCE.json"
rc=0
out_sp_stale="$(PATH="$TEST_PATH" MOCK_DOCKER_LOG="$WORK/docker-sp-stale.log" SOURCE_DATE_EPOCH="1700000123" \
    "$TEST_SH" "$REPO/scripts/release-build.sh" --container --single-pass --allow-dev-key --targets x86_64-unknown-linux-musl --out-dir "$DIST_SP_STALE" 2>&1)" || rc=$?
assert_ok "4l: --single-pass --allow-dev-key refuses stale HGY-PROVENANCE.json" test "$rc" -ne 0
assert_contains "4m: single-pass stale provenance refusal names file" "$out_sp_stale" "HGY-PROVENANCE.json"

# Clean REPO before running clean-tree regression tests for HIGH 2 and private registry sanitization.
rm -f "$REPO/DIRTY.tmp"

# 5. HIGH 2 regressions: --assets-only MUST verify archive member structure & extracted hgy SHA-384 == pass1 == pass2.
DIST_FORGE="$WORK/dist-forge"
PATH="$TEST_PATH" MOCK_DOCKER_LOG="$WORK/docker-forge.log" SOURCE_DATE_EPOCH="1700000123" \
    "$TEST_SH" "$REPO/scripts/release-build.sh" --container --targets x86_64-unknown-linux-musl --out-dir "$DIST_FORGE" >/dev/null
printf 'unrelated-binary-bytes\n' > "$WORK/unrelated-bin"
fake_bin_sha="$(sha384_hex "$WORK/unrelated-bin")"
receipt_forge="$DIST_FORGE/hgy-v0.1.18-x86_64-unknown-linux-musl.open-receipt.json"
awk -v fake="$fake_bin_sha" '
    /"binary_pass1_sha384":/ { print "  \"binary_pass1_sha384\": \"" fake "\","; next }
    /"binary_pass2_sha384":/ { print "  \"binary_pass2_sha384\": \"" fake "\","; next }
    { print }
' "$receipt_forge" > "${receipt_forge}.tmp" && mv -f "${receipt_forge}.tmp" "$receipt_forge"
rc=0
out_forge="$(PATH="$TEST_PATH" "$TEST_SH" "$REPO/scripts/release-build.sh" --assets-only --targets x86_64-unknown-linux-musl --out-dir "$DIST_FORGE" 2>&1)" || rc=$?
assert_ok "5a: --assets-only fails closed on forged matching binary_pass1==binary_pass2 mismatching extracted hgy" test "$rc" -ne 0
assert_contains "5b: forged binary hash error mentions extracted hgy SHA-384" "$out_forge" "does not match extracted hgy SHA-384"

# 5c-5d: Hostile symlink archive member rejected even if archive_sha384 & binary digests match synthetic values.
DIST_SYM_ARCH="$WORK/dist-sym-archive"
mkdir -p "$DIST_SYM_ARCH" "$WORK/sym-tar/hgy-v0.1.18-x86_64-unknown-linux-musl"
printf 'bin\n' > "$WORK/sym-tar/hgy-v0.1.18-x86_64-unknown-linux-musl/hgy"
ln -s hgy "$WORK/sym-tar/hgy-v0.1.18-x86_64-unknown-linux-musl/extra-link"
tar -C "$WORK/sym-tar" -czf "$DIST_SYM_ARCH/hgy-v0.1.18-x86_64-unknown-linux-musl.tar.gz" "hgy-v0.1.18-x86_64-unknown-linux-musl"
sym_arch_sha="$(sha384_hex "$DIST_SYM_ARCH/hgy-v0.1.18-x86_64-unknown-linux-musl.tar.gz")"
sym_bin_sha="$(sha384_hex "$WORK/sym-tar/hgy-v0.1.18-x86_64-unknown-linux-musl/hgy")"
cat > "$DIST_SYM_ARCH/hgy-v0.1.18-x86_64-unknown-linux-musl.open-receipt.json" <<EOF
{
  "archive_name": "hgy-v0.1.18-x86_64-unknown-linux-musl.tar.gz",
  "archive_sha384": "$sym_arch_sha",
  "binary_pass1_sha384": "$sym_bin_sha",
  "binary_pass2_sha384": "$sym_bin_sha",
  "builder_image": "hg-builder@sha256:ded36945d3a63ebc0d06f5171630617a3668bf643195c73d0ae38f4a000438c9",
  "cargo_lock_sha256": "$expected_lock_sha256",
  "clean_source_verified": true,
  "open_commit": "$COMMIT_0118",
  "reproducible_two_build_verified": true,
  "rust_toolchain": "$TOOLCHAIN_REL",
  "source_date_epoch": 1700000123,
  "target": "x86_64-unknown-linux-musl",
  "version": "v0.1.18"
}
EOF
rc=0
out_sym_arch="$(PATH="$TEST_PATH" "$TEST_SH" "$REPO/scripts/release-build.sh" --assets-only --targets x86_64-unknown-linux-musl --out-dir "$DIST_SYM_ARCH" 2>&1)" || rc=$?
assert_ok "5c: --assets-only refuses archive with extra members" test "$rc" -ne 0
assert_contains "5d: extra member archive refusal names member allowlist check" "$out_sym_arch" "allowlist"

# 5c2-5d2: Archive whose ONLY member path is allowed (`.../hgy`), except `hgy` itself is a symlink.
DIST_SYM_ONLY="$WORK/dist-sym-only"
mkdir -p "$DIST_SYM_ONLY" "$WORK/sym-only/hgy-v0.1.18-x86_64-unknown-linux-musl"
ln -s /bin/sh "$WORK/sym-only/hgy-v0.1.18-x86_64-unknown-linux-musl/hgy"
tar -C "$WORK/sym-only" -czf "$DIST_SYM_ONLY/hgy-v0.1.18-x86_64-unknown-linux-musl.tar.gz" "hgy-v0.1.18-x86_64-unknown-linux-musl/hgy"
sym_only_arch_sha="$(sha384_hex "$DIST_SYM_ONLY/hgy-v0.1.18-x86_64-unknown-linux-musl.tar.gz")"
cat > "$DIST_SYM_ONLY/hgy-v0.1.18-x86_64-unknown-linux-musl.open-receipt.json" <<EOF
{
  "archive_name": "hgy-v0.1.18-x86_64-unknown-linux-musl.tar.gz",
  "archive_sha384": "$sym_only_arch_sha",
  "binary_pass1_sha384": "$sym_bin_sha",
  "binary_pass2_sha384": "$sym_bin_sha",
  "builder_image": "hg-builder@sha256:ded36945d3a63ebc0d06f5171630617a3668bf643195c73d0ae38f4a000438c9",
  "cargo_lock_sha256": "$expected_lock_sha256",
  "clean_source_verified": true,
  "open_commit": "$COMMIT_0118",
  "reproducible_two_build_verified": true,
  "rust_toolchain": "$TOOLCHAIN_REL",
  "source_date_epoch": 1700000123,
  "target": "x86_64-unknown-linux-musl",
  "version": "v0.1.18"
}
EOF
rc=0
out_sym_only="$(PATH="$TEST_PATH" "$TEST_SH" "$REPO/scripts/release-build.sh" --assets-only --targets x86_64-unknown-linux-musl --out-dir "$DIST_SYM_ONLY" 2>&1)" || rc=$?
assert_ok "5c2: --assets-only refuses symlinked hgy member inside allowed path" test "$rc" -ne 0
assert_contains "5d2: symlinked hgy archive refusal names symlinks/hardlinks" "$out_sym_only" "symlinks/hardlinks"

# 5e-5f: Mismatched Cargo.lock SHA-256 in receipt fails closed on --assets-only.
DIST_LOCK="$WORK/dist-lock-mismatch"
PATH="$TEST_PATH" MOCK_DOCKER_LOG="$WORK/docker-lock.log" SOURCE_DATE_EPOCH="1700000123" \
    "$TEST_SH" "$REPO/scripts/release-build.sh" --container --targets x86_64-unknown-linux-musl --out-dir "$DIST_LOCK" >/dev/null
receipt_lock="$DIST_LOCK/hgy-v0.1.18-x86_64-unknown-linux-musl.open-receipt.json"
awk '
    /"cargo_lock_sha256":/ { print "  \"cargo_lock_sha256\": \"0000000000000000000000000000000000000000000000000000000000000000\","; next }
    { print }
' "$receipt_lock" > "${receipt_lock}.tmp" && mv -f "${receipt_lock}.tmp" "$receipt_lock"
rc=0
out_lock="$(PATH="$TEST_PATH" "$TEST_SH" "$REPO/scripts/release-build.sh" --assets-only --targets x86_64-unknown-linux-musl --out-dir "$DIST_LOCK" 2>&1)" || rc=$?
assert_ok "5e: --assets-only refuses Cargo.lock SHA-256 mismatch" test "$rc" -ne 0
assert_contains "5f: lockfile mismatch error mentions Cargo.lock SHA-256" "$out_lock" "Cargo.lock SHA-256 mismatch"

# 6. Private registry hostname/namespace redaction in HGY-PROVENANCE.json.
DIST_PRIV_IMG="$WORK/dist-priv-img"
priv_digest="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
PATH="$TEST_PATH" MOCK_DOCKER_LOG="$WORK/docker-priv.log" SOURCE_DATE_EPOCH="1700000123" \
    "$TEST_SH" "$REPO/scripts/release-build.sh" --container --targets x86_64-unknown-linux-musl \
    --builder-image-amd64 "registry.private-corp.internal/secret-team/hg-builder@sha256:${priv_digest}" \
    --out-dir "$DIST_PRIV_IMG" >/dev/null
prov_priv="$(cat "$DIST_PRIV_IMG/HGY-PROVENANCE.json")"
assert_contains "6a: provenance publishes bare digest for custom registry override" "$prov_priv" "\"builder_image\": \"sha256:${priv_digest}\""
assert_not_contains "6b: provenance NEVER leaks private registry hostname" "$prov_priv" "private-corp.internal"
assert_not_contains "6c: provenance NEVER leaks private registry namespace" "$prov_priv" "secret-team"

# 8. Two Linux targets make four container passes: all of them run, two at a time.
mkdir -p "$WORK/count"
PATH="$TEST_PATH" MOCK_DOCKER_LOG="$WORK/docker-count.log" MOCK_COUNT_DIR="$WORK/count" SOURCE_DATE_EPOCH="1700000123" \
    "$TEST_SH" "$REPO/scripts/release-build.sh" --container --targets x86_64-unknown-linux-musl,aarch64-unknown-linux-musl --out-dir "$WORK/dist-count" >/dev/null
assert_ok "8a: all four container passes ran" test "$(wc -l < "$WORK/docker-count.log" | tr -d ' ')" = "4"
assert_ok "8b: two container passes at a time, never more and not one by one" test "$(sort -n "$WORK/count/counts" | tail -n 1)" = "2"
mkdir -p "$WORK/count-32"
PATH="$TEST_PATH" MOCK_DOCKER_LOG="$WORK/docker-count-32.log" MOCK_COUNT_DIR="$WORK/count-32" MOCK_DOCKER_MEMORY="33500000000" SOURCE_DATE_EPOCH="1700000123" \
    "$TEST_SH" "$REPO/scripts/release-build.sh" --container --targets x86_64-unknown-linux-musl,aarch64-unknown-linux-musl --out-dir "$WORK/dist-count-32" >/dev/null
assert_ok "8c: four container passes at a time when Docker is set to 32 GB" test "$(sort -n "$WORK/count-32/counts" | tail -n 1)" = "4"
if [[ "$HOST_TRIPLE" == *apple-darwin ]]; then
    mkdir -p "$WORK/count-native"
    PATH="$TEST_PATH" MOCK_CARGO_LOG="$WORK/cargo-count.log" MOCK_COUNT_DIR="$WORK/count-native" SOURCE_DATE_EPOCH="1700000123" \
        "$TEST_SH" "$REPO/scripts/release-build.sh" --targets "$HOST_TRIPLE" --out-dir "$WORK/dist-count-native" >/dev/null
    assert_ok "8d: both native passes of a target ran" test "$(wc -l < "$WORK/cargo-count.log" | tr -d ' ')" = "2"
    assert_ok "8e: they run at the same time" test "$(sort -n "$WORK/count-native/native-counts" | tail -n 1)" = "2"
    assert_ok "8f: each has its own target directory" test "$(grep -o '[^ =]*=/bba-target' "$WORK/cargo-count.log" | sort -u | wc -l | tr -d ' ')" = "2"
fi

# 9. One pass fails while another container and two native builds run and two passes wait.
HOLD="$WORK/hold"
mkdir -p "$HOLD"
hold_targets="x86_64-unknown-linux-musl,aarch64-unknown-linux-musl"
hold_native=0
if [[ "$HOST_TRIPLE" == *apple-darwin ]]; then
    hold_targets="$hold_targets,$HOST_TRIPLE"
    hold_native=1
fi
rc=0
hold_started="$(date +%s)"
out_hold="$(PATH="$TEST_PATH" MOCK_DOCKER_LOG="$WORK/docker-hold.log" MOCK_CARGO_LOG="$WORK/cargo-hold.log" MOCK_HOLD_DIR="$HOLD" MOCK_NATIVE_HOLD="$hold_native" SOURCE_DATE_EPOCH="1700000123" \
    "$TEST_SH" "$REPO/scripts/release-build.sh" --container --targets "$hold_targets" --out-dir "$WORK/dist-hold" 2>&1)" || rc=$?
hold_secs=$(( $(date +%s) - hold_started ))
assert_ok "9a: the build ends with the exit code of the failed pass" test "$rc" -eq 101
assert_ok "9b: it ends within seconds, not after the others" test "$hold_secs" -lt 25
assert_ok "9c: the container that still ran is stopped by its own ID" test -e "$HOLD/killed.cid-x86_64-unknown-linux-musl-pass-2"
assert_not_contains "9d: no waiting pass starts" "$(cat "$WORK/docker-hold.log")" "target=aarch64-unknown-linux-musl"
if [[ "$hold_native" -eq 1 ]]; then
    assert_ok "9e: the compilers below both native cargos are gone" bash -c 'for f in "$1"/native-pid.*; do ! kill -0 "${f##*.}" 2>/dev/null || exit 1; done' _ "$HOLD"
fi
assert_contains "9f: the output of the failed pass is shown" "$out_hold" "simulated compiler killed by signal 9"
assert_ok "9g: the last line names the failed pass" test "$(printf '%s\n' "$out_hold" | tail -n 1)" = "error: build worker failed (target=x86_64-unknown-linux-musl, stage=pass-1, exit=101)"
assert_ok "9h: nothing is packaged" bash -c '! ls "$1"/*.tar.gz >/dev/null 2>&1' _ "$WORK/dist-hold"

echo "passed: $pass failed: $fail"
[ "$fail" -eq 0 ]
