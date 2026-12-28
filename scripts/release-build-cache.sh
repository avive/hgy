# shellcheck shell=bash
# Persistent Cargo target caches for Hyperground release container builds.
# Sourced by scripts/release-build.sh; runs under macOS /bin/bash 3.2.
#
# Each build pass keeps its own cache: a docker volume mounted at the container's
# CARGO_TARGET_DIR. What the cache may carry from one build to the next is the third-party
# dependencies only:
#   - the key hashes the lockfile's external packages (name, version, source, checksum), not
#     the workspace's own versions, so a release's version bump keeps the cache; plus
#     rust-toolchain.toml, the builder image, the target and RUSTFLAGS;
#   - every build first removes the workspace's own packages from the cache (`cargo clean -p`
#     for each lockfile package without a source), so our code is always compiled from the
#     checkout in hand: cargo's freshness check compares file times, which a checkout of other
#     content can beat;
#   - a rehearsal (a dirty tree or a development key) uses caches of its own (kind "<kind>-dev"),
#     never a release build's.
# The two passes never share a cache, so the two-build SHA-384 match still compares two
# independent builds.
#
# A volume counts as warm only after a build that used it succeeded (a marker on the host); a
# volume left by a failed or interrupted build starts cold again. Proof that a warm build equals
# a cold one: until a key has a proof file, a build whose first pass is warm runs its second pass
# cold; when the two match, the proof is written. Modes (HG_BUILD_CACHE, or --cold on the build
# script): warm (default), cold (both passes start from an empty cache), off (no cache: the
# ephemeral container target of before).

HG_BUILD_CACHE_MODE="${HG_BUILD_CACHE:-warm}"
HG_BUILD_CACHE_DIR="${HG_BUILD_CACHE_DIR:-$HOME/.cache/hg-release-build}"

hg_cache_check_mode() {
    case "$HG_BUILD_CACHE_MODE" in
        warm|cold|off) return 0 ;;
        *) echo "error: HG_BUILD_CACHE must be warm, cold or off (got '$HG_BUILD_CACHE_MODE')" >&2; return 2 ;;
    esac
}

hg_cache_sha256() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum | awk '{print $1}'
    else
        shasum -a 256 | awk '{print $1}'
    fi
}

# hg_cache_external_packages <lockfile>: one "name version source checksum" line per package that
# comes from a registry or git, in lockfile order. The workspace's own packages (no source) are
# left out, so their version bumps don't change the key.
hg_cache_external_packages() {
    awk '
        function flush() { if (name != "" && src != "") print name, ver, src, sum; name = ""; ver = ""; src = ""; sum = "" }
        /^\[\[package\]\]/ { flush(); next }
        /^name = /     { name = $3 }
        /^version = /  { ver = $3 }
        /^source = /   { src = $3 }
        /^checksum = / { sum = $3 }
        END { flush() }
    ' "$1"
}

# hg_cache_local_packages <lockfile>: the workspace's own package names (no source), one line;
# nothing when there is no lockfile (the key then refuses to cache).
hg_cache_local_packages() {
    [ -f "$1" ] || { echo; return 0; }
    awk '
        function flush() { if (name != "" && src == "") { gsub(/"/, "", name); printf "%s%s", sep, name; sep = " " } name = ""; src = "" }
        /^\[\[package\]\]/ { flush(); next }
        /^name = /   { name = $3 }
        /^source = / { src = $3 }
        END { flush(); print "" }
    ' "$1"
}

# hg_cache_key <lockfile> <toolchain file> <image or "native"> <target> <rustflags>: 16 hex.
hg_cache_key() {
    local deps_sha toolchain_sha
    [ -f "$1" ] || { echo "error: build cache key: no lockfile at $1" >&2; return 1; }
    [ -f "$2" ] || { echo "error: build cache key: no toolchain file at $2" >&2; return 1; }
    deps_sha="$(hg_cache_external_packages "$1" | hg_cache_sha256)" || return 1
    toolchain_sha="$(hg_cache_sha256 < "$2")" || return 1
    printf 'hg-build-cache-v2\n%s\n%s\n%s\n%s\n%s\n' \
        "$deps_sha" "$toolchain_sha" "$3" "$4" "$5" | hg_cache_sha256 | cut -c1-16
}

# hg_cache_name <kind> <target> <pass> <key>: a docker volume name.
hg_cache_name() {
    printf 'hg-target-%s-%s-p%s-%s' "$1" "$2" "$3" "$4"
}

hg_cache_proof_file() {
    printf '%s/proofs/%s-%s-%s' "$HG_BUILD_CACHE_DIR" "$1" "$2" "$3"
}

hg_cache_marker_file() {
    printf '%s/populated/%s' "$HG_BUILD_CACHE_DIR" "$1"
}

# hg_cache_has_proof <kind> <target> <key>
hg_cache_has_proof() {
    [ -s "$(hg_cache_proof_file "$1" "$2" "$3")" ]
}

# hg_cache_write_proof <kind> <target> <key> <sha384> <pass 1 state> <pass 2 state>: records a
# warm pass matching a cold one. Does nothing unless exactly one pass was cold.
hg_cache_write_proof() {
    local file
    [ "$5" != "$6" ] || return 0
    file="$(hg_cache_proof_file "$1" "$2" "$3")"
    mkdir -p "$(dirname "$file")" || return 1
    printf 'sha384=%s pass1=%s pass2=%s at=%s\n' "$4" "$5" "$6" \
        "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$file.tmp.$$" && mv -f "$file.tmp.$$" "$file"
    echo "OK: build cache proven for $1/$2 key $3: a warm and a cold pass produced the same SHA-384"
}

# hg_cache_mark_populated <volume>: a build that used the volume succeeded, so it is warm.
hg_cache_mark_populated() {
    local file
    file="$(hg_cache_marker_file "$1")"
    mkdir -p "$(dirname "$file")" || return 1
    date -u +%Y-%m-%dT%H:%M:%SZ > "$file"
}

# hg_cache_volume_exists <name>
hg_cache_volume_exists() {
    docker volume inspect "$1" >/dev/null 2>&1
}

# hg_cache_volume_warm <name>: the volume exists and a build that used it succeeded.
hg_cache_volume_warm() {
    hg_cache_volume_exists "$1" && [ -f "$(hg_cache_marker_file "$1")" ]
}

# hg_cache_prepare_volume <name> <cold 0|1>: keeps a warm volume, and otherwise (cold asked, or
# no successful build behind it) starts the volume empty. Either way the volume loses its marker,
# which comes back only when this build succeeds: a build that fails or is stopped leaves it half
# written. Removes the same pass's volumes of other keys. Prints "warm" or "cold".
hg_cache_prepare_volume() {
    local name="$1" cold="$2" state="cold" prefix other
    if [ "$cold" != "1" ] && hg_cache_volume_warm "$name"; then
        state="warm"
    elif hg_cache_volume_exists "$name"; then
        docker volume rm -f "$name" >/dev/null || return 1
    fi
    rm -f "$(hg_cache_marker_file "$name")"
    docker volume create "$name" >/dev/null || return 1
    prefix="${name%-*}-"
    for other in $(docker volume ls -q --filter "name=$prefix" 2>/dev/null); do
        case "$other" in
            "$name") ;;
            "$prefix"????????????????)
                docker volume rm -f "$other" >/dev/null 2>&1 || true
                rm -f "$(hg_cache_marker_file "$other")"
                ;;
        esac
    done
    echo "$state"
}

# hg_cache_plan <kind> <target> <key> <pass 1 warm 0|1>: prints "<cold1> <cold2>" (0 or 1 each)
# for the mode, and forces the second pass cold while the key has no proof and the first pass
# would be warm.
hg_cache_plan() {
    case "$HG_BUILD_CACHE_MODE" in
        cold|off) echo "1 1"; return 0 ;;
    esac
    if hg_cache_has_proof "$1" "$2" "$3"; then
        echo "0 0"
    elif [ "$4" = "1" ]; then
        echo "0 1"
    else
        echo "0 0"
    fi
}
