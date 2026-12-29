#!/usr/bin/env bash
# Tests for scripts/release-build-cache.sh (per-pass Cargo target caches) against a fake
# `docker` that keeps volumes as files. No docker, no network. Checks:
#   1. the key is stable; it changes with an external package (version or checksum), the
#      toolchain, the image, the target and RUSTFLAGS, and not with the workspace's own versions;
#   2. the workspace's own packages (no source) are listed for cleaning; no lockfile lists none;
#   3. the plan: warm passes with a proof, a cold second pass while a key has no proof and the
#      first pass is warm, both cold in cold mode;
#   4. a volume is warm only after a build that used it succeeded (a marker): a new one is cold,
#      one left by a failed or interrupted build starts cold and empty again, a marked one is
#      reused with its contents, cold empties it, and the same pass's volumes of other keys are
#      pruned with their markers while other passes and kinds stay;
#   5. a proof is written only when exactly one pass was cold;
#   6. an unknown mode is refused.
# Usage: scripts/test-release-build-cache.sh [<library>] [<shell>]
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
LIB="${1:-$HERE/release-build-cache.sh}"
LOCAL_SH="${2:-/bin/bash}"

ROOT="$(mktemp -d /tmp/build-cache-test.XXXXXX)" || { echo "error: mktemp failed" >&2; exit 2; }
case "$ROOT" in
    /tmp/build-cache-test.?*) ;;
    *) echo "error: unexpected temp dir '$ROOT'" >&2; exit 2 ;;
esac
trap 'rm -rf "$ROOT"' EXIT

mkdir -p "$ROOT/bin" "$ROOT/volumes"
cat > "$ROOT/bin/docker" <<'EOF'
#!/usr/bin/env bash
V="${FAKE_VOLUMES:?}"
[ "$1" = "volume" ] || { echo "fake docker: unexpected $*" >&2; exit 9; }
case "$2" in
    inspect) [ -e "$V/$3" ] ;;
    create) [ -e "$V/$3" ] || echo "created" > "$V/$3"; echo "$3" ;;
    rm) [ "$3" = "-f" ] && shift; rm -f "$V/$3" ;;
    ls)
        filter=""
        [ "$3" = "-q" ] && [ "$4" = "--filter" ] && filter="${5#name=}"
        for f in "$V"/*; do
            [ -e "$f" ] || continue
            b="$(basename "$f")"
            case "$b" in *"$filter"*) echo "$b" ;; esac
        done
        ;;
    *) echo "fake docker: unexpected $*" >&2; exit 9 ;;
esac
EOF
chmod +x "$ROOT/bin/docker"

pass=0
fail=0
# t <name> <expected> <shell snippet run with the library sourced>
t() {
    local got
    got="$(env PATH="$ROOT/bin:$PATH" FAKE_VOLUMES="$ROOT/volumes" HG_BUILD_CACHE_DIR="$ROOT/cache" \
        HG_BUILD_CACHE="${MODE:-warm}" "$LOCAL_SH" -c ". '$LIB'; $3" 2>&1)"
    if [ "$got" = "$2" ]; then
        pass=$((pass + 1)); echo "PASS $1"
    else
        fail=$((fail + 1)); echo "FAIL $1"; echo "    want: $2"; echo "    got:  $got"
    fi
}

# A lockfile with two external packages and two of the workspace's own.
lockfile() {
    # lockfile <path> <workspace version> <serde version> <serde checksum>
    cat > "$1" <<LOCK
version = 4

[[package]]
name = "bba-proto"
version = "$2"
dependencies = [
 "serde",
]

[[package]]
name = "serde"
version = "$3"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "$4"

[[package]]
name = "hgy"
version = "$2"

[[package]]
name = "tokio"
version = "1.53.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "beef"
LOCK
}
lockfile "$ROOT/Cargo.lock" 0.1.9 1.0.200 aaaa
lockfile "$ROOT/Cargo.lock.bumped" 0.1.10 1.0.200 aaaa
lockfile "$ROOT/Cargo.lock.serde" 0.1.9 1.0.201 aaaa
lockfile "$ROOT/Cargo.lock.checksum" 0.1.9 1.0.200 bbbb
printf '[toolchain]\nchannel = "1.101.0"\n' > "$ROOT/toolchain.toml"
printf '[toolchain]\nchannel = "1.99.2"\n' > "$ROOT/toolchain.other"
key() { env HG_BUILD_CACHE_DIR="$ROOT/cache" "$LOCAL_SH" -c ". '$LIB'; hg_cache_key \"\$@\"" _ "$@"; }

BASE="$(key "$ROOT/Cargo.lock" "$ROOT/toolchain.toml" img@sha256:1 x86_64-unknown-linux-musl "--remap a")"
t "the key is 16 hex characters" "16" "k=\$(hg_cache_key '$ROOT/Cargo.lock' '$ROOT/toolchain.toml' img@sha256:1 x86_64-unknown-linux-musl '--remap a'); case \$k in *[!0-9a-f]*) echo bad ;; *) echo \${#k} ;; esac"
t "the key is stable" "$BASE" "hg_cache_key '$ROOT/Cargo.lock' '$ROOT/toolchain.toml' img@sha256:1 x86_64-unknown-linux-musl '--remap a'"
t "a release's version bump keeps the key" "$BASE" "hg_cache_key '$ROOT/Cargo.lock.bumped' '$ROOT/toolchain.toml' img@sha256:1 x86_64-unknown-linux-musl '--remap a'"
for variant in \
    "$ROOT/Cargo.lock.serde|$ROOT/toolchain.toml|img@sha256:1|x86_64-unknown-linux-musl|--remap a" \
    "$ROOT/Cargo.lock.checksum|$ROOT/toolchain.toml|img@sha256:1|x86_64-unknown-linux-musl|--remap a" \
    "$ROOT/Cargo.lock|$ROOT/toolchain.other|img@sha256:1|x86_64-unknown-linux-musl|--remap a" \
    "$ROOT/Cargo.lock|$ROOT/toolchain.toml|img@sha256:2|x86_64-unknown-linux-musl|--remap a" \
    "$ROOT/Cargo.lock|$ROOT/toolchain.toml|img@sha256:1|aarch64-unknown-linux-musl|--remap a" \
    "$ROOT/Cargo.lock|$ROOT/toolchain.toml|img@sha256:1|x86_64-unknown-linux-musl|--remap b"; do
    IFS='|' read -r l c i g r <<VARIANT
$variant
VARIANT
    other="$(key "$l" "$c" "$i" "$g" "$r")"
    if [ "$other" != "$BASE" ]; then pass=$((pass + 1)); echo "PASS the key changes with $variant"; else fail=$((fail + 1)); echo "FAIL the key ignores $variant"; fi
done
t "a missing lockfile refuses a key" "1" "hg_cache_key '$ROOT/none.lock' '$ROOT/toolchain.toml' i t r >/dev/null 2>&1; echo \$?"

t "the workspace's own packages" "bba-proto hgy" "hg_cache_local_packages '$ROOT/Cargo.lock'"
t "no lockfile lists none" "" "hg_cache_local_packages '$ROOT/none.lock'"

K="0123456789abcdef"
t "the name" "hg-target-hgy-x86_64-unknown-linux-musl-p1-$K" "hg_cache_name hgy x86_64-unknown-linux-musl 1 $K"

t "plan: no proof, first pass not warm: both as they are" "0 0" "hg_cache_plan hgy t $K 0"
t "plan: no proof, first pass warm: second pass cold" "0 1" "hg_cache_plan hgy t $K 1"
mkdir -p "$ROOT/cache/proofs" && echo "sha384=x" > "$ROOT/cache/proofs/hgy-t-$K"
t "plan: with a proof, both warm" "0 0" "hg_cache_plan hgy t $K 1"
MODE=cold t "plan: cold mode, both cold" "1 1" "hg_cache_plan hgy t $K 1"
rm -f "$ROOT/cache/proofs/hgy-t-$K"

V1="hg-target-hgy-t-p1-$K"
V1OLD="hg-target-hgy-t-p1-fedcba9876543210"
V2OLD="hg-target-hgy-t-p2-fedcba9876543210"
DEVOLD="hg-target-hgy-dev-t-p1-fedcba9876543210"
mkdir -p "$ROOT/cache/populated"
for v in $V1OLD $V2OLD $DEVOLD; do echo old > "$ROOT/volumes/$v"; date > "$ROOT/cache/populated/$v"; done
t "prepare: a new volume is cold" "cold" "hg_cache_prepare_volume $V1 0"
t "prepare: the same pass's other keys are pruned, markers too" "absent absent" "[ -e '$ROOT/volumes/$V1OLD' ] && printf 'present ' || printf 'absent '; [ -e '$ROOT/cache/populated/$V1OLD' ] && echo present || echo absent"
t "prepare: other passes and kinds stay" "present present" "for v in $V2OLD $DEVOLD; do [ -e '$ROOT/volumes/'\$v ] && printf 'present ' || printf 'absent '; done | sed 's/ \$//'"
# A build that filled the volume and then failed or was interrupted leaves no marker.
echo half-built > "$ROOT/volumes/$V1"
t "warm: a volume without a marker isn't warm" "no" "hg_cache_volume_warm $V1 && echo yes || echo no"
t "prepare: an unmarked volume starts cold and empty" "cold created" "s=\$(hg_cache_prepare_volume $V1 0); echo \$s \$(cat '$ROOT/volumes/$V1')"
echo built > "$ROOT/volumes/$V1"
t "mark: a successful build marks the volume warm" "yes" "hg_cache_mark_populated $V1; hg_cache_volume_warm $V1 && echo yes || echo no"
t "prepare: a marked volume is warm" "warm" "hg_cache_prepare_volume $V1 0"
t "prepare: warm keeps the contents" "built" "cat '$ROOT/volumes/$V1'"
t "prepare: a warm volume in use has no marker until its build succeeds" "no yes" "hg_cache_volume_warm $V1 && printf 'yes ' || printf 'no '; hg_cache_mark_populated $V1; hg_cache_volume_warm $V1 && echo yes || echo no"
t "prepare: cold empties it and drops its marker" "cold created no" "s=\$(hg_cache_prepare_volume $V1 1); w=\$(hg_cache_volume_warm $V1 && echo yes || echo no); echo \$s \$(cat '$ROOT/volumes/$V1') \$w"

t "proof: same states write nothing" "absent" "hg_cache_write_proof hgy t $K abc warm warm; [ -e '$ROOT/cache/proofs/hgy-t-$K' ] && echo present || echo absent"
t "proof: a warm and a cold pass write it" "sha384=abc pass1=warm pass2=cold" "hg_cache_write_proof hgy t $K abc warm cold >/dev/null; cut -d' ' -f1-3 '$ROOT/cache/proofs/hgy-t-$K'"
t "proof: has_proof sees it" "yes" "hg_cache_has_proof hgy t $K && echo yes"

MODE=sometimes t "an unknown mode is refused" "error: HG_BUILD_CACHE must be warm, cold or off (got 'sometimes')
2" "hg_cache_check_mode; echo \$?"

echo "passed: $pass failed: $fail"
[ "$fail" -eq 0 ]
