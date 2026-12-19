---
title: Check that hgy was built from source
description: Independently verify signed checksums, HGY-PROVENANCE.json, the installed binary bytes, and a reproducible rebuild from github.com/avive/hgy.
kind: concept
---

Signed release assets prove who signed a tarball, and reproducible builds prove which exact commit compiled the executable inside it. Do **not** execute the `hgy` binary you are auditing until you have cryptographically verified its bytes on disk: verify `SHA384SUMS` and `HGY-PROVENANCE.json` with an independent tool first, check out the exact `open_commit` hash from that authenticated manifest, rebuild from source, and compare executable and archive digests directly.

## What each check proves

| Layer | What it proves | Trust anchor / input |
|---|---|---|
| Signed `SHA384SUMS` (independent verifier) | Every listed release file (`HGY-PROVENANCE.json`, `.tar.gz`, `install.sh`, `SKILL.md`, `RELEASE_SIGNING_KEY.pub`) was approved by the holder of the offline ML-DSA-87 release seed | Pinned `RELEASE_SIGNING_KEY.pub` (SHA-384 `e8ea13733db663ab920e954ef5063037b06c0e1e6c17e094ae8024171f79f40fc6fc715e51e6483ae7a98467b165c8f4`), verified via OpenSSL 3.5+ or a trusted separate verifier |
| `HGY-PROVENANCE.json` | Published from the upcoming release *(planned)*; binds `%CLI_TAG%` to exact 40-char `open_commit`, full `cargo_lock_sha256`, `rust_toolchain`, `source_date_epoch`, `clean_source_verified`, digest-pinned `builder_image`, and matching two-pass binary and archive SHA-384 digests | Verified against signed `SHA384SUMS` before reading or trusting any field |
| Installed vs. extracted binary comparison | The `hgy` executable installed on disk is byte-for-byte identical to the verified release archive's `hgy` member and recorded `binary_pass1_sha384` / `binary_pass2_sha384` | Direct disk hashing (`shasum -a 384` / `sha384sum` / `cmp`) without running the unverified binary |
| Reproducible rebuild (`scripts/release-build.sh`, upcoming release *(planned)*) | The exact `open_commit` in `github.com/avive/hgy` compiles to the same `hgy` binary bytes and decompressed tar stream | Clean source checkout pinned by `open_commit` + `Cargo.lock` + pinned `rust:1.99.1` builder image |

## 1. Authenticate `SHA384SUMS` and `HGY-PROVENANCE.json` independently

First create a private (`0700`) temporary workspace, define portable SHA-384 and SHA-256 helpers (`sha384sum`/`sha256sum`, `shasum`, or `openssl dgst`), and check whether your local `openssl` supports ML-DSA-87:

```sh
TARGET="x86_64-unknown-linux-musl"   # match your platform
WORK_DIR=""
REPRO_DIR=""
SIG_OK=0
if WORK_DIR="$(mktemp -d)" && REPRO_DIR="$(mktemp -d)"; then
  chmod 700 "$WORK_DIR" "$REPRO_DIR"
else
  printf 'FAIL: could not create private temporary directories\n' >&2
fi

sha384_file() {
  if command -v sha384sum >/dev/null 2>&1; then
    sha384sum "$1" | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 384 "$1" | awk '{print tolower($1)}'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha384 "$1" | awk '{print tolower($NF)}'
  else
    printf 'FAIL: need sha384sum, shasum, or openssl in PATH\n' >&2
    return 1
  fi
}
sha384_stream() {
  if command -v sha384sum >/dev/null 2>&1; then
    sha384sum | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 384 | awk '{print tolower($1)}'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha384 | awk '{print tolower($NF)}'
  else
    printf 'FAIL: need sha384sum, shasum, or openssl in PATH\n' >&2
    return 1
  fi
}
sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print tolower($1)}'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "$1" | awk '{print tolower($NF)}'
  else
    printf 'FAIL: need sha256sum, shasum, or openssl in PATH\n' >&2
    return 1
  fi
}

if openssl list -signature-algorithms 2>/dev/null | grep -qi mldsa87; then
  printf 'OK: local openssl supports ML-DSA-87 (use OpenSSL verification below)\n'
else
  printf 'NOTE: local openssl lacks ML-DSA-87 (use an independent host or separate TRUSTED_HGY verifier below)\n'
fi
```

Download `SHA384SUMS`, `SHA384SUMS.mldsa87.sig`, `RELEASE_SIGNING_KEY.pub`, your target archive (`hgy-%CLI_TAG%-${TARGET}.tar.gz`), and (from the upcoming release *(planned)*) `HGY-PROVENANCE.json` from the GitHub release today — or, from the upcoming release *(planned)*, from `%API_ORIGIN%/hgy/%CLI_TAG%/` — into `"$WORK_DIR"`.

Choose the verifier that matches the capability check above:

- **If local `openssl` lacks ML-DSA-87**, verify with an **independently trusted verifier** — OpenSSL 3.5+ on another host, a separately installed and previously verified `TRUSTED_HGY` executable, or `cargo run --locked -p hgy -- verify-release` built from a source checkout whose commit and `RELEASE_SIGNING_KEY.pub` you authenticated independently. Set `TRUSTED_HGY` and `INSTALLED_HGY` as separate absolute paths and refuse if they point to the same file (`-ef` or equal path), never running the unverified `INSTALLED_HGY` binary to audit itself and never choosing a verifier commit from an unverified `HGY-PROVENANCE.json`. For releases with `HGY-PROVENANCE.json` (from the upcoming release *(planned)*), pass explicit `--file` flags for every downloaded asset (for earlier releases, `0.1.10` and earlier, omit `--file HGY-PROVENANCE.json`):

```sh
INSTALLED_HGY="$(command -v hgy || true)"
TRUSTED_HGY="/path/to/independently-verified-hgy"   # separate absolute path
SIG_OK=0
if (
  set -eu
  test -n "${WORK_DIR:-}" && test -d "$WORK_DIR"
  case "${INSTALLED_HGY:-}" in /*) ;; *) printf 'FAIL: INSTALLED_HGY (%s) must be an absolute path\n' "${INSTALLED_HGY:-}" >&2; exit 1 ;; esac
  case "${TRUSTED_HGY:-}" in /*) ;; *) printf 'FAIL: TRUSTED_HGY (%s) must be an absolute path\n' "${TRUSTED_HGY:-}" >&2; exit 1 ;; esac
  if [ "$TRUSTED_HGY" = "$INSTALLED_HGY" ] || [ "$TRUSTED_HGY" -ef "$INSTALLED_HGY" ]; then
    printf 'FAIL: TRUSTED_HGY (%s) must not match INSTALLED_HGY (%s)\n' "$TRUSTED_HGY" "$INSTALLED_HGY" >&2
    exit 1
  fi
  test -f "$TRUSTED_HGY" && test -x "$TRUSTED_HGY" \
    || { printf 'FAIL: %s is not a regular executable\n' "$TRUSTED_HGY" >&2; exit 1; }
  cd "$WORK_DIR"
  "$TRUSTED_HGY" verify-release \
    --version "%CLI_TAG%" \
    --sums SHA384SUMS \
    --sig SHA384SUMS.mldsa87.sig \
    --file RELEASE_SIGNING_KEY.pub \
    --file HGY-PROVENANCE.json \
    --file "hgy-%CLI_TAG%-${TARGET}.tar.gz"
); then
  SIG_OK=1
  printf 'OK: signature verified via separate trusted binary %s\n' "$TRUSTED_HGY"
else
  SIG_OK=0
  printf 'FAIL: ML-DSA-87 verification failed — aborting\n' >&2
fi
```

- **If local `openssl` supports ML-DSA-87 (OpenSSL 3.5+)**, check the downloaded public key against the pinned fingerprint, convert it to SubjectPublicKeyInfo DER, reconstruct the `bba-release-checksums-v1` message, and verify `SHA384SUMS.mldsa87.sig` directly without running `hgy` (see also `open/install.sh` in the repository for the pre-wrapped SPKI `PUBLIC KEY` PEM block). Running checks inside `( set -eu; ... )` keeps your interactive shell open while failing closed on any mismatch:

```sh
SIG_OK=0
if (
  set -eu
  test -n "${WORK_DIR:-}" && test -d "$WORK_DIR"
  cd "$WORK_DIR"

  # 1. Confirm RELEASE_SIGNING_KEY.pub matches the pinned Hyperground release key
  EXPECTED_PUB_SHA384="e8ea13733db663ab920e954ef5063037b06c0e1e6c17e094ae8024171f79f40fc6fc715e51e6483ae7a98467b165c8f4"
  ACTUAL_PUB_SHA384="$(sha384_file RELEASE_SIGNING_KEY.pub)"
  test "$ACTUAL_PUB_SHA384" = "$EXPECTED_PUB_SHA384" \
    || { printf 'FAIL: RELEASE_SIGNING_KEY.pub fingerprint mismatch (%s)\n' "$ACTUAL_PUB_SHA384" >&2; exit 1; }

  # 2. Wrap the 2,592-byte raw ML-DSA-87 public key with the RFC 9881 SPKI header
  {
    printf '\060\202\012\062\060\013\006\011\140\206\110\001\145\003\004\003\023\003\202\012\041\000'
    awk '!/^[[:space:]]*(#|$|-----)/ { gsub(/[[:space:]]+/, ""); printf "%s", $0 }' RELEASE_SIGNING_KEY.pub \
      | openssl base64 -d -A
  } > release-pubkey.der
  openssl pkey -pubin -inform DER -in release-pubkey.der -noout \
    || { printf 'FAIL: failed to parse release-pubkey.der with OpenSSL\n' >&2; exit 1; }

  # 3. Decode the signature and verify SHA384SUMS under bba-release-checksums-v1
  awk '{ gsub(/[[:space:]]+/, ""); printf "%s", $0 }' SHA384SUMS.mldsa87.sig \
    | openssl base64 -d -A > SHA384SUMS.mldsa87.sig.raw
  test "$(wc -c < SHA384SUMS.mldsa87.sig.raw | awk '{print $1}')" = "4627" \
    || { printf 'FAIL: invalid ML-DSA-87 signature length\n' >&2; exit 1; }

  write_u32_be() {
    printf '%b' "$(printf '\\0%03o\\0%03o\\0%03o\\0%03o' \
      $((($1 / 16777216) % 256)) $((($1 / 65536) % 256)) $((($1 / 256) % 256)) $(($1 % 256)))"
  }
  VER="%CLI_TAG%"
  VER_LEN="$(printf '%s' "$VER" | wc -c | awk '{print $1}')"
  SUMS_LEN="$(wc -c < SHA384SUMS | awk '{print $1}')"
  test "$SUMS_LEN" -gt 0 \
    || { printf 'FAIL: empty SHA384SUMS\n' >&2; exit 1; }
  {
    printf 'bba-release-checksums-v1'
    printf '\000\000\001\001\001'
    write_u32_be "$VER_LEN"
    printf '%s' "$VER"
    write_u32_be "$SUMS_LEN"
    cat SHA384SUMS
  } > release-checksums-msg.bin

  openssl pkeyutl -verify -rawin -pubin -keyform DER -inkey release-pubkey.der \
    -in release-checksums-msg.bin -sigfile SHA384SUMS.mldsa87.sig.raw \
    || { printf 'FAIL: ML-DSA-87 signature verification failed for SHA384SUMS (%s)\n' "$VER" >&2; exit 1; }
); then
  SIG_OK=1
  printf 'OK: OpenSSL ML-DSA-87 signature verified (%s)\n' "%CLI_TAG%"
else
  SIG_OK=0
  printf 'FAIL: Step 1 OpenSSL signature check failed — aborting\n' >&2
fi
```

Once the ML-DSA-87 signature verifies (`SIG_OK=1`), require every downloaded release file to appear as a unique entry in the signed `SHA384SUMS` manifest and verify its actual SHA-384 digest directly. For releases with `HGY-PROVENANCE.json` (from the upcoming release *(planned)*), require `RELEASE_SIGNING_KEY.pub`, `HGY-PROVENANCE.json`, and your target archive:

```sh
(
  set -eu
  test "${SIG_OK:-0}" = "1" || { printf 'FAIL: signature verification did not pass — aborting\n' >&2; exit 1; }
  test -n "${WORK_DIR:-}" && test -d "$WORK_DIR"
  test -n "${TARGET:-}" || { printf 'FAIL: TARGET is empty\n' >&2; exit 1; }
  cd "$WORK_DIR"
  ARCHIVE="hgy-%CLI_TAG%-${TARGET}.tar.gz"
  for req in RELEASE_SIGNING_KEY.pub HGY-PROVENANCE.json "$ARCHIVE"; do
    expected="$(awk -v f="$req" '
      { sub(/\r$/, "") }
      length($0) >= 99 && substr($0, 97, 2) == "  " && substr($0, 1, 96) ~ /^[0-9a-f]+$/ && substr($0, 99) == f {
        count++
        digest = substr($0, 1, 96)
      }
      END { if (count == 1) print digest }
    ' SHA384SUMS)"
    test -n "$expected" \
      || { printf 'FAIL: %s missing or duplicated in signed SHA384SUMS\n' "$req" >&2; exit 1; }
    actual="$(sha384_file "$req")"
    test "$actual" = "$expected" \
      || { printf 'FAIL: SHA-384 mismatch for %s (expected %s, got %s)\n' "$req" "$expected" "$actual" >&2; exit 1; }
  done
  printf 'OK: signed SHA384SUMS covers RELEASE_SIGNING_KEY.pub, HGY-PROVENANCE.json, and %s\n' "$ARCHIVE"
) || printf 'FAIL: signed manifest verification failed\n' >&2
```

Earlier releases (`0.1.10` and earlier) do not publish `HGY-PROVENANCE.json` and verify with the signature and checksum steps only: run the same loop above with `for req in RELEASE_SIGNING_KEY.pub "$ARCHIVE"; do` (omitting `HGY-PROVENANCE.json`), or run the independently trusted `verify-release` command above without `--file HGY-PROVENANCE.json`. Then extract `hgy-%CLI_TAG%-${TARGET}/hgy` from `"$WORK_DIR/$ARCHIVE"` and compare it directly against `$INSTALLED_HGY` with `cmp -s`, skipping the `HGY-PROVENANCE.json` checks in the rest of this guide.

Once verified, inspect `HGY-PROVENANCE.json` (`schema: "hgy-provenance-v1"`):

- `version` and `open_commit`: the release tag (`%CLI_TAG%`) and authoritative 40-character commit SHA in `https://github.com/avive/hgy`.
- `cargo_lock_sha256`: SHA-256 digest of the complete `Cargo.lock` used for the build.
- `clean_source_verified`: `true` only when built from a clean committed checkout with no local edits.
- `reproducible_two_build_verified`: `true` only when two independent build passes produced identical binary SHA-384 digests matching the packaged archive.
- `rust_toolchain` and `source_date_epoch`: the pinned toolchain channel (`rust-toolchain.toml`) and deterministic archive timestamp.
- `release_pubkey_sha384`: SHA-384 digest of `RELEASE_SIGNING_KEY.pub`.
- `targets.<target>`: per-target `archive_name`, `archive_sha384`, `binary_pass1_sha384`, `binary_pass2_sha384`, and `builder_image` (`"native"`, an allowlisted `<image>@sha256:...` reference, or `"sha256:..."` for container builds).

## 2. Verify the installed `hgy` binary bytes directly

Before running the installed `hgy` binary on your system, extract the `hgy` member from the verified `.tar.gz` and fail closed unless its bytes, the installed executable on disk, `targets.<target>.binary_pass1_sha384`, and `binary_pass2_sha384` in the verified `HGY-PROVENANCE.json` all match:

```sh
(
  set -eu
  test "${SIG_OK:-0}" = "1" || { printf 'FAIL: signature verification did not pass — aborting\n' >&2; exit 1; }
  test -n "${WORK_DIR:-}" && test -d "$WORK_DIR"
  cd "$WORK_DIR"
  INSTALLED_HGY="${INSTALLED_HGY:-$(command -v hgy || true)}"
  test -n "$INSTALLED_HGY" || { printf 'FAIL: hgy not found in PATH\n' >&2; exit 1; }
  test -f "$INSTALLED_HGY" && test -x "$INSTALLED_HGY" \
    || { printf 'FAIL: %s is not a regular executable\n' "$INSTALLED_HGY" >&2; exit 1; }

  ARCHIVE="hgy-%CLI_TAG%-${TARGET}.tar.gz"
  tar -xOzf "$ARCHIVE" "hgy-%CLI_TAG%-${TARGET}/hgy" > hgy.release-extracted \
    || { printf 'FAIL: could not extract hgy binary from %s\n' "$ARCHIVE" >&2; exit 1; }
  test -s hgy.release-extracted \
    || { printf 'FAIL: extracted hgy binary is empty\n' >&2; exit 1; }

  cmp -s "$INSTALLED_HGY" hgy.release-extracted \
    || { printf 'FAIL: installed binary %s differs from verified release binary\n' "$INSTALLED_HGY" >&2; exit 1; }

  GOT_BIN_SHA="$(sha384_file hgy.release-extracted)"
  PROV_P1="$(jq -er --arg t "$TARGET" '.targets[$t].binary_pass1_sha384' HGY-PROVENANCE.json)" \
    || { printf 'FAIL: missing targets[%s].binary_pass1_sha384 in HGY-PROVENANCE.json\n' "$TARGET" >&2; exit 1; }
  PROV_P2="$(jq -er --arg t "$TARGET" '.targets[$t].binary_pass2_sha384' HGY-PROVENANCE.json)" \
    || { printf 'FAIL: missing targets[%s].binary_pass2_sha384 in HGY-PROVENANCE.json\n' "$TARGET" >&2; exit 1; }
  PROV_REPRO="$(jq -er --arg t "$TARGET" '.targets[$t].reproducible_two_build_verified' HGY-PROVENANCE.json)" \
    || { printf 'FAIL: target not marked reproducible_two_build_verified in HGY-PROVENANCE.json\n' >&2; exit 1; }

  test "$PROV_REPRO" = "true" \
    || { printf 'FAIL: HGY-PROVENANCE.json target not two-pass verified\n' >&2; exit 1; }
  test "$GOT_BIN_SHA" = "$PROV_P1" && test "$PROV_P1" = "$PROV_P2" \
    || { printf 'FAIL: binary SHA-384 mismatch (extracted=%s, pass1=%s, pass2=%s)\n' "$GOT_BIN_SHA" "$PROV_P1" "$PROV_P2" >&2; exit 1; }
  printf 'OK: installed hgy matches extracted release binary and provenance (%s)\n' "$GOT_BIN_SHA"
) || printf 'FAIL: installed binary check failed\n' >&2
```

All four values (installed binary on disk, extracted `hgy` member, `binary_pass1_sha384`, and `binary_pass2_sha384`) must be identical before proceeding. Only after those digests match is it meaningful to inspect `hgy version --json` and confirm its `build_commit` matches `open_commit`.

## 3. Reproduce the build from the exact `open_commit`

You can rebuild the release binaries and tarballs directly from the public [`github.com/avive/hgy`](https://github.com/avive/hgy) repository with no private code or signing keys:

1. Clone the repository and check out the **exact `open_commit`** from your authenticated `HGY-PROVENANCE.json` (never trust a mutable Git tag name without enforcing equality with `open_commit`), and verify `Cargo.lock` matches `cargo_lock_sha256` before executing any script in the checkout:

   ```sh
   rm -rf "$WORK_DIR/src" && mkdir -p "$WORK_DIR/src" && chmod 700 "$WORK_DIR/src"
   (
     set -eu
     test "${SIG_OK:-0}" = "1" || { printf 'FAIL: signature verification did not pass — aborting\n' >&2; exit 1; }
     PROV_FILE="$WORK_DIR/HGY-PROVENANCE.json"
     OPEN_COMMIT="$(jq -er '.open_commit' "$PROV_FILE")"
     LOCK_SHA256="$(jq -er '.cargo_lock_sha256' "$PROV_FILE")"

     git clone https://github.com/avive/hgy "$WORK_DIR/src/hgy"
     cd "$WORK_DIR/src/hgy"
     git checkout --detach "$OPEN_COMMIT"
     test "$(git rev-parse HEAD)" = "$OPEN_COMMIT"
     test "$(sha256_file Cargo.lock)" = "$LOCK_SHA256"

     # Optional cross-check: confirm the public git tag points to that same commit
     git ls-remote --tags origin "refs/tags/%CLI_TAG%" "refs/tags/%CLI_TAG%^{}"
   ) || printf 'FAIL: clean open_commit / Cargo.lock verification failed\n' >&2
   ```

2. For Linux musl binaries (`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`), inspect `scripts/builder/Dockerfile` (which adds `cmake`, `musl-tools`, and the matching musl target onto the digest-pinned upstream `rust:1.99.1-trixie` base image) and build the local builder image(s) (skip this step when `TARGET` is a macOS triple; pass `--arch amd64` or `--arch arm64` to build only one architecture):

   ```sh
   (
     set -eu
     test "${SIG_OK:-0}" = "1" || { printf 'FAIL: signature verification did not pass — aborting\n' >&2; exit 1; }
     cd "$WORK_DIR/src/hgy"
     scripts/build-builder-images.sh --arch all
   ) || printf 'FAIL: builder image build failed\n' >&2
   ```

   `scripts/build-builder-images.sh` writes each image's `.digest_ref` and installed Debian package versions to `${HG_BUILDER_ARCHIVE_DIR:-$HOME/.local/state/hg-builder-images}/hg-builder-<toolchain>-<arch>.manifest.json`; `HGY-PROVENANCE.json` records `rust_toolchain`, `cargo_lock_sha256`, and `builder_image`. Inside the builder container, compilation uses `--remap-path-prefix=/work=/bba`, `HGY_BUILD_COMMIT`, `CONST_RANDOM_SEED`, `--locked`, and `SOURCE_DATE_EPOCH`.

   Linux rebuilds with Docker Engine's classic image store may need the bare image ID; see the issue list

3. Run the release build on that clean commit for `"$TARGET"` (GNU `tar` is required, e.g. `brew install gnu-tar` on macOS). Native macOS builds install the pinned `"$RUST_TOOLCHAIN"` / `"$TARGET"` via `rustup` and pre-populate the Cargo cache with `cargo fetch --locked --target "$TARGET"` before invoking `scripts/release-build.sh`, because `scripts/release-build.sh` runs `cargo build --release --offline --locked` natively (and keeps the git checkout clean for `clean_source_verified`). For Linux `--container` targets, when `${CARGO_HOME:-$HOME/.cargo}/registry` already exists on the host, `scripts/release-build.sh` mounts it read-only as `/cargo-host` and also builds `--offline --locked` inside the container (when absent, the container fetches `--locked` online); the script below refreshes an existing host registry with `cargo fetch --locked` when `rustup` is available, or you can set `CARGO_HOME` to an unused path on a container-only host to bypass a partial host registry. Read the target-specific `source_date_epoch` (and `rust_toolchain`) from your authenticated `HGY-PROVENANCE.json` — the top-level `source_date_epoch` is omitted when assembled targets have different epochs — and for Linux musl targets read `.digest_ref` from the local builder manifest into a quoted variable:

   ```sh
   (
     set -eu
     test "${SIG_OK:-0}" = "1" || { printf 'FAIL: signature verification did not pass — aborting\n' >&2; exit 1; }
     test -n "${TARGET:-}" || { printf 'FAIL: TARGET is empty\n' >&2; exit 1; }
     test -n "${WORK_DIR:-}" && test -d "$WORK_DIR"
     test -n "${REPRO_DIR:-}" && test -d "$REPRO_DIR"
     PROV_FILE="$WORK_DIR/HGY-PROVENANCE.json"
     test -f "$PROV_FILE" || { printf 'FAIL: %s is missing\n' "$PROV_FILE" >&2; exit 1; }
     cd "$WORK_DIR/src/hgy"

     REPRO_EPOCH="$(jq -er --arg t "$TARGET" '.targets[$t].source_date_epoch' "$PROV_FILE")" \
       || { printf 'FAIL: missing targets[%s].source_date_epoch in %s\n' "$TARGET" "$PROV_FILE" >&2; exit 1; }
     RUST_TOOLCHAIN="$(jq -er --arg t "$TARGET" '.targets[$t].rust_toolchain' "$PROV_FILE")" \
       || { printf 'FAIL: missing targets[%s].rust_toolchain in %s\n' "$TARGET" "$PROV_FILE" >&2; exit 1; }
     BUILDER_DIR="${HG_BUILDER_ARCHIVE_DIR:-$HOME/.local/state/hg-builder-images}"
     HOST_CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}"
     set -- --version "%CLI_TAG%" --skip-checks --targets "$TARGET" --out-dir "$REPRO_DIR"
     case "$TARGET" in
       x86_64-unknown-linux-musl)
         IMG="$(jq -er '.digest_ref' "$BUILDER_DIR/hg-builder-${RUST_TOOLCHAIN}-amd64.manifest.json")" \
           || { printf 'FAIL: missing amd64 builder manifest in %s\n' "$BUILDER_DIR" >&2; exit 1; }
         if [ -d "${HOST_CARGO_HOME}/registry" ] && command -v rustup >/dev/null 2>&1; then
           if ! rustup run "$RUST_TOOLCHAIN" cargo --version >/dev/null 2>&1; then
             rustup toolchain install "$RUST_TOOLCHAIN" --profile minimal \
               || { printf 'FAIL: could not install rustup toolchain %s\n' "$RUST_TOOLCHAIN" >&2; exit 1; }
           fi
           rustup run "$RUST_TOOLCHAIN" cargo fetch --locked --manifest-path Cargo.toml --target "$TARGET" \
             || { printf 'FAIL: cargo fetch failed for %s\n' "$TARGET" >&2; exit 1; }
         fi
         set -- "$@" --container --builder-image-amd64 "$IMG"
         ;;
       aarch64-unknown-linux-musl)
         IMG="$(jq -er '.digest_ref' "$BUILDER_DIR/hg-builder-${RUST_TOOLCHAIN}-arm64.manifest.json")" \
           || { printf 'FAIL: missing arm64 builder manifest in %s\n' "$BUILDER_DIR" >&2; exit 1; }
         if [ -d "${HOST_CARGO_HOME}/registry" ] && command -v rustup >/dev/null 2>&1; then
           if ! rustup run "$RUST_TOOLCHAIN" cargo --version >/dev/null 2>&1; then
             rustup toolchain install "$RUST_TOOLCHAIN" --profile minimal \
               || { printf 'FAIL: could not install rustup toolchain %s\n' "$RUST_TOOLCHAIN" >&2; exit 1; }
           fi
           rustup run "$RUST_TOOLCHAIN" cargo fetch --locked --manifest-path Cargo.toml --target "$TARGET" \
             || { printf 'FAIL: cargo fetch failed for %s\n' "$TARGET" >&2; exit 1; }
         fi
         set -- "$@" --container --builder-image-arm64 "$IMG"
         ;;
       aarch64-apple-darwin|x86_64-apple-darwin)
         command -v rustup >/dev/null 2>&1 \
           || { printf 'FAIL: rustup is required for native macOS builds\n' >&2; exit 1; }
         if ! rustup run "$RUST_TOOLCHAIN" rustc -vV >/dev/null 2>&1; then
           rustup toolchain install "$RUST_TOOLCHAIN" --profile minimal \
             || { printf 'FAIL: could not install rustup toolchain %s\n' "$RUST_TOOLCHAIN" >&2; exit 1; }
         fi
         if ! rustup target list --toolchain "$RUST_TOOLCHAIN" --installed | grep -Fxq "$TARGET"; then
           rustup target add "$TARGET" --toolchain "$RUST_TOOLCHAIN" \
             || { printf 'FAIL: could not install rustup target %s\n' "$TARGET" >&2; exit 1; }
         fi
         rustup run "$RUST_TOOLCHAIN" cargo fetch --locked --manifest-path Cargo.toml --target "$TARGET" \
           || { printf 'FAIL: cargo fetch failed for %s\n' "$TARGET" >&2; exit 1; }
         ;;
       *)
         printf 'FAIL: unsupported TARGET %s\n' "$TARGET" >&2
         exit 1
         ;;
     esac
     env SOURCE_DATE_EPOCH="$REPRO_EPOCH" scripts/release-build.sh "$@" \
       || { printf 'FAIL: reproducible rebuild failed for %s\n' "$TARGET" >&2; exit 1; }
   ) || printf 'FAIL: reproducible rebuild failed\n' >&2
   ```

4. Fail closed unless **both** the freshly rebuilt `hgy` executable bytes and the decompressed tar stream (`gzip -dc …`) match your installed binary, downloaded archive, and authenticated `HGY-PROVENANCE.json` (comparing the decompressed tar stream avoids false mismatches from unpinned `gzip` container framing across hosts):

   ```sh
   (
     set -eu
     test "${SIG_OK:-0}" = "1" || { printf 'FAIL: signature verification did not pass — aborting\n' >&2; exit 1; }
     test -n "${WORK_DIR:-}" && test -d "$WORK_DIR"
     test -n "${REPRO_DIR:-}" && test -d "$REPRO_DIR"
     PROV_FILE="$WORK_DIR/HGY-PROVENANCE.json"
     DOWNLOAD_ARCHIVE="$WORK_DIR/hgy-%CLI_TAG%-${TARGET}.tar.gz"
     REPRO_ARCHIVE="$REPRO_DIR/hgy-%CLI_TAG%-${TARGET}.tar.gz"

     tar -xOzf "$REPRO_ARCHIVE" "hgy-%CLI_TAG%-${TARGET}/hgy" > "$REPRO_DIR/hgy.rebuilt" \
       || { printf 'FAIL: could not extract rebuilt hgy binary\n' >&2; exit 1; }
     test -s "$REPRO_DIR/hgy.rebuilt" \
       || { printf 'FAIL: rebuilt hgy binary is empty\n' >&2; exit 1; }

     INSTALLED_HGY="${INSTALLED_HGY:-$(command -v hgy || true)}"
     test -n "$INSTALLED_HGY" || { printf 'FAIL: hgy not found in PATH\n' >&2; exit 1; }
     cmp -s "$REPRO_DIR/hgy.rebuilt" "$INSTALLED_HGY" \
       || { printf 'FAIL: rebuilt binary differs from installed hgy on disk\n' >&2; exit 1; }

     REBUILT_BIN_SHA="$(sha384_file "$REPRO_DIR/hgy.rebuilt")"
     WANT_BIN_SHA="$(jq -er --arg t "$TARGET" '.targets[$t].binary_pass1_sha384' "$PROV_FILE")"
     test "$REBUILT_BIN_SHA" = "$WANT_BIN_SHA" \
       || { printf 'FAIL: rebuilt binary SHA-384 mismatch (got %s, want %s)\n' "$REBUILT_BIN_SHA" "$WANT_BIN_SHA" >&2; exit 1; }

     REBUILT_TAR_SHA="$(gzip -dc "$REPRO_ARCHIVE" | sha384_stream)"
     DOWNLOADED_TAR_SHA="$(gzip -dc "$DOWNLOAD_ARCHIVE" | sha384_stream)"
     test "$REBUILT_TAR_SHA" = "$DOWNLOADED_TAR_SHA" \
       || { printf 'FAIL: decompressed tar stream mismatch (rebuilt=%s, downloaded=%s)\n' "$REBUILT_TAR_SHA" "$DOWNLOADED_TAR_SHA" >&2; exit 1; }

     printf 'OK: rebuilt hgy binary (%s) and decompressed tar stream (%s) match provenance and download\n' "$REBUILT_BIN_SHA" "$REBUILT_TAR_SHA"
   ) || printf 'FAIL: rebuild comparison failed\n' >&2
   ```

:::note[Linux vs. macOS builds]
The two static Linux musl binaries build inside containers (`x86_64` and `arm64`), making them reproducible across machines with the same `rust:1.99.1` builder image. The macOS archives build natively on Apple hardware (`builder_image: "native"`), so exact archive byte-identity on macOS also depends on matching the macOS Xcode / CLT SDK version.
:::

If you prefer compiling directly into `~/.cargo/bin` without creating release tarballs, verify your checked-out `Cargo.lock` and `OPEN_COMMIT` first, then run from that inspected clone:

```sh
HGY_BUILD_COMMIT="$OPEN_COMMIT" cargo install --locked --path crates/bba-cli
```

Setting `HGY_BUILD_COMMIT="$OPEN_COMMIT"` when building from an exact verified checkout stamps `build_commit` into `hgy version --json`.

## Related pages

- [`hgy verify-release`](/cli/verify-release/): offline ML-DSA-87 signature and SHA-384 verification command.
- [Quickstart: install the CLI](/start/quickstart/#install-the-cli): Homebrew, signed installer trust model, and first-install verification.
- [Tech stack and architecture](/start/tech-stack/): workspace crates, pinned dependencies, and release build pipeline.
