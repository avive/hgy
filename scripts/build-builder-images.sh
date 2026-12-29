#!/usr/bin/env bash
# Build, archive, and restore the local prebuilt release builder images
# (`hg-builder:1.101.0-amd64` and `hg-builder:1.101.0-arm64`) from the digest-pinned
# upstream `rust:1.101.0-trixie` base images with `cmake`, `musl-tools`, and the musl
# Rust targets preinstalled.
#
# Usage:
#   scripts/build-builder-images.sh [--arch all|amd64|arm64] [--no-cache] [--save-dir <dir>] [--no-save]
#   scripts/build-builder-images.sh --save-only [--arch all|amd64|arm64] [--save-dir <dir>]
#   scripts/build-builder-images.sh --restore   [--arch all|amd64|arm64] [--save-dir <dir>]
#
# Saves each built image with `docker save`, its SHA-256 checksum, and a JSON manifest
# (recording the exact `hg-builder@sha256:<64-hex>` digest and installed Debian package
# versions) into `--save-dir` (default: ~/.local/state/hg-builder-images) so a `docker
# system prune` never breaks reproducible release builds.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DOCKERFILE_DIR="$SCRIPT_DIR/builder"

# Upstream digest-pinned rust:1.101.0-trixie base images.
BASE_RUST_1_101_0_AMD64="rust@sha256:abe11595426b8dab9c19607bab211e597f898c29148de8fd81921b05f866cc9e"
BASE_RUST_1_101_0_ARM64="rust@sha256:2224790c676c9ad5e925e4c6af708255245cc7d102c00ed2d7796d94ab95dfe3"
TOOLCHAIN="1.101.0"

ARCH_MODE="all"
NO_CACHE=0
SAVE_IMAGES=1
SAVE_ONLY=0
RESTORE_MODE=0
SAVE_DIR="${HG_BUILDER_ARCHIVE_DIR:-$HOME/.local/state/hg-builder-images}"

usage() {
    cat <<'EOF'
Usage: scripts/build-builder-images.sh [OPTIONS]

Options:
  --arch <all|amd64|arm64>  Which architecture image(s) to process (default: all)
  --no-cache                Pass --no-cache to docker build
  --save-dir <dir>          Directory for archived image tarballs + SHA-256 manifests
                            (default: ~/.local/state/hg-builder-images)
  --no-save                 Skip archiving images to --save-dir after build
  --save-only               Archive and verify existing local builder images without rebuilding
  --restore                 Verify archive SHA-256 and `docker load` builder images from --save-dir
  -h, --help                Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --arch)
            ARCH_MODE="${2:?missing value for --arch}"
            shift 2
            ;;
        --no-cache)
            NO_CACHE=1
            shift
            ;;
        --save-dir)
            SAVE_DIR="${2:?missing value for --save-dir}"
            shift 2
            ;;
        --no-save)
            SAVE_IMAGES=0
            shift
            ;;
        --save-only)
            SAVE_ONLY=1
            shift
            ;;
        --restore)
            RESTORE_MODE=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "error: unknown option '$1'" >&2
            usage >&2
            exit 2
            ;;
    esac
done

if [[ "$SAVE_ONLY" -eq 1 && "$RESTORE_MODE" -eq 1 ]]; then
    echo "error: --save-only and --restore cannot be combined" >&2
    exit 2
fi

case "$ARCH_MODE" in
    all|amd64|arm64) ;;
    *)
        echo "error: --arch must be all, amd64, or arm64 (got '$ARCH_MODE')" >&2
        exit 2
        ;;
esac

command -v docker >/dev/null 2>&1 || { echo "error: docker not found in PATH" >&2; exit 1; }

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

inspect_digest_ref() {
    local tag="$1"
    local digest_ref
    digest_ref="$(docker image inspect --format '{{index .RepoDigests 0}}' "$tag" 2>/dev/null || true)"
    if [[ -z "$digest_ref" ]]; then
        local img_id
        img_id="$(docker image inspect --format '{{.Id}}' "$tag")"
        digest_ref="hg-builder@${img_id}"
    fi
    if [[ ! "$digest_ref" =~ ^[^[:space:]]+@sha256:[0-9a-f]{64}$ ]]; then
        echo "error: unexpected digest reference '$digest_ref' for $tag" >&2
        exit 1
    fi
    printf '%s\n' "$digest_ref"
}

verify_offline_image() {
    local digest_ref="$1" platform="$2" musl_target="$3"
    echo "==> Verifying $digest_ref offline (--network none)" >&2
    docker run --rm --platform "$platform" --network none "$digest_ref" sh -eu -c '
        rustc -vV | grep -E "^(release|host):"
        cmake --version | head -n 1
        musl-gcc --version | head -n 1
        rustup target list --installed | grep -Fxq "'"$musl_target"'"
    ' >&2
}

save_arch_archive() {
    local arch="$1" platform="$2" base_img="$3" musl_target="$4" tag="$5" digest_ref="$6"
    mkdir -p "$SAVE_DIR"
    local tar_name="hg-builder-${TOOLCHAIN}-${arch}.tar"
    local tar_path="$SAVE_DIR/$tar_name"
    local tmp_tar="$SAVE_DIR/.${tar_name}.tmp.$$"
    local manifest_path="$SAVE_DIR/hg-builder-${TOOLCHAIN}-${arch}.manifest.json"
    local sha_path="$SAVE_DIR/${tar_name}.sha256"

    echo "==> Archiving $tag ($digest_ref) to $tar_path" >&2
    docker save -o "$tmp_tar" "$tag"
    mv -f "$tmp_tar" "$tar_path"
    local tar_sha
    tar_sha="$(sha256_of_file "$tar_path")"
    printf '%s  %s\n' "$tar_sha" "$tar_name" > "$sha_path"

    local pkgs
    pkgs="$(docker run --rm --platform "$platform" --network none "$digest_ref" \
        dpkg-query -W -f='${Package}=${Version}\n' cmake musl-tools gcc libc6-dev 2>/dev/null | tr '\n' ' ' | sed 's/[[:space:]]*$//' || true)"

    cat > "$manifest_path" <<EOF
{
  "arch": "$arch",
  "platform": "$platform",
  "toolchain": "$TOOLCHAIN",
  "musl_target": "$musl_target",
  "base_image": "$base_img",
  "tag": "$tag",
  "digest_ref": "$digest_ref",
  "archive_file": "$tar_name",
  "archive_sha256": "$tar_sha",
  "packages": "$pkgs",
  "saved_utc": "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
}
EOF
    echo "==> Archived $tar_path (sha256=$tar_sha, manifest=$manifest_path)" >&2
}

restore_arch() {
    local arch="$1" platform="$2" musl_target="$3"
    local tag="hg-builder:${TOOLCHAIN}-${arch}"
    local tar_name="hg-builder-${TOOLCHAIN}-${arch}.tar"
    local tar_path="$SAVE_DIR/$tar_name"
    local manifest_path="$SAVE_DIR/hg-builder-${TOOLCHAIN}-${arch}.manifest.json"

    [[ -f "$tar_path" ]] || { echo "error: missing builder archive $tar_path" >&2; exit 1; }
    [[ -f "$manifest_path" ]] || { echo "error: missing builder manifest $manifest_path" >&2; exit 1; }
    command -v jq >/dev/null 2>&1 || { echo "error: jq is required for --restore" >&2; exit 1; }

    local want_sha got_sha want_digest got_digest
    want_sha="$(jq -r '.archive_sha256' "$manifest_path")"
    want_digest="$(jq -r '.digest_ref' "$manifest_path")"
    got_sha="$(sha256_of_file "$tar_path")"
    if [[ "$got_sha" != "$want_sha" ]]; then
        echo "error: builder archive SHA-256 mismatch for $tar_path (got=$got_sha want=$want_sha)" >&2
        exit 1
    fi
    echo "==> Restoring $tag from verified archive $tar_path (sha256=$got_sha)" >&2
    docker load -i "$tar_path" >&2
    got_digest="$(inspect_digest_ref "$tag")"
    if [[ "$got_digest" != "$want_digest" ]]; then
        echo "error: restored image digest mismatch for $tag (got=$got_digest want=$want_digest)" >&2
        exit 1
    fi
    verify_offline_image "$got_digest" "$platform" "$musl_target"
    printf '%s=%s\n' "$arch" "$got_digest"
}

process_arch() {
    local arch="$1" platform="$2" base_img="$3" musl_target="$4"
    local tag="hg-builder:${TOOLCHAIN}-${arch}"

    if [[ "$RESTORE_MODE" -eq 1 ]]; then
        restore_arch "$arch" "$platform" "$musl_target"
        return 0
    fi

    if [[ "$SAVE_ONLY" -eq 0 ]]; then
        echo "==> Building $tag ($platform) from $base_img (musl target: $musl_target)" >&2
        local extra=()
        if [[ "$NO_CACHE" -eq 1 ]]; then
            extra+=(--no-cache)
        fi
        docker build \
            --platform "$platform" \
            --build-arg "BASE_IMAGE=$base_img" \
            --build-arg "MUSL_TARGET=$musl_target" \
            -t "$tag" \
            ${extra[@]+"${extra[@]}"} \
            "$DOCKERFILE_DIR" >&2
    else
        docker image inspect "$tag" >/dev/null 2>&1 || {
            echo "error: local image '$tag' not found (run without --save-only or use --restore)" >&2
            exit 1
        }
    fi

    local digest_ref
    digest_ref="$(inspect_digest_ref "$tag")"
    verify_offline_image "$digest_ref" "$platform" "$musl_target"
    if [[ "$SAVE_IMAGES" -eq 1 || "$SAVE_ONLY" -eq 1 ]]; then
        save_arch_archive "$arch" "$platform" "$base_img" "$musl_target" "$tag" "$digest_ref"
    fi

    printf '%s=%s\n' "$arch" "$digest_ref"
}

if [[ "$ARCH_MODE" == "all" || "$ARCH_MODE" == "amd64" ]]; then
    process_arch "amd64" "linux/amd64" "$BASE_RUST_1_101_0_AMD64" "x86_64-unknown-linux-musl"
fi
if [[ "$ARCH_MODE" == "all" || "$ARCH_MODE" == "arm64" ]]; then
    process_arch "arm64" "linux/arm64" "$BASE_RUST_1_101_0_ARM64" "aarch64-unknown-linux-musl"
fi
