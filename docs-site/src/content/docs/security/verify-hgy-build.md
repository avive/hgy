---
title: Check that hgy was built from source
description: Independently verify signed SHA384SUMS, HGY-PROVENANCE.json, and installed hgy binary bytes without running the binary being audited.
kind: concept
---

Signed release assets prove who approved a tarball, and `HGY-PROVENANCE.json` records which source commit compiled the executable inside it. Do **not** execute the `hgy` binary you are auditing until you have cryptographically verified its bytes on disk: verify `SHA384SUMS` with an independent tool first, require every downloaded file's SHA-384 digest to match that signed manifest, and then compare the installed executable byte-for-byte against the verified archive member and provenance digests. A step-by-step source rebuild-and-compare recipe is planned *(planned)*; today `open/scripts/release-build.sh` is the build the release uses.

## What each check proves

| Layer | What it proves | Trust anchor / input |
|---|---|---|
| Signed `SHA384SUMS` (independent verifier) | Every listed release file (`HGY-PROVENANCE.json`, `.tar.gz`, `install.sh`, `SKILL.md`, `RELEASE_SIGNING_KEY.pub`) was approved by the holder of the offline ML-DSA-87 release seed | Pinned `RELEASE_SIGNING_KEY.pub` (SHA-384 `e8ea13733db663ab920e954ef5063037b06c0e1e6c17e094ae8024171f79f40fc6fc715e51e6483ae7a98467b165c8f4`), verified via OpenSSL 3.5+ or a trusted separate verifier |
| `HGY-PROVENANCE.json` | Published from the upcoming release *(planned)*; binds `%CLI_TAG%` to exact 40-char `open_commit`, full `cargo_lock_sha256`, `rust_toolchain`, `source_date_epoch`, `clean_source_verified`, digest-pinned `builder_image`, and matching two-pass binary and archive SHA-384 digests | Verified against signed `SHA384SUMS` before reading or trusting any field |
| Installed vs. extracted binary comparison | The `hgy` executable installed on disk is byte-for-byte identical to the verified release archive's `hgy` member and recorded `binary_pass1_sha384` / `binary_pass2_sha384` | Direct disk hashing (`sha384sum` / `shasum -a 384` / `openssl dgst`) and `cmp -s` without running the unverified binary |
| Source build pipeline (`open/scripts/release-build.sh`) | Deterministic release artifacts compiled from clean `open_commit` + `Cargo.lock`; step-by-step local rebuild-and-compare guide is planned *(planned)* | Recorded inputs in authenticated `HGY-PROVENANCE.json` |

## 1. Authenticate `SHA384SUMS` and `HGY-PROVENANCE.json` independently

First create a private (`0700`) temporary directory, define a portable SHA-384 helper (`sha384sum`, `shasum`, or `openssl dgst`), initialize `SIG_OK=0` and `ASSETS_OK=0`, and check whether your local `openssl` supports ML-DSA-87:

```sh
TARGET="x86_64-unknown-linux-musl"   # match your platform
WORK_DIR=""
SIG_OK=0
ASSETS_OK=0
if WORK_DIR="$(mktemp -d)"; then
  chmod 700 "$WORK_DIR"
else
  printf 'FAIL: could not create private temporary directory\n' >&2
fi

sha384_file() {
  test -f "$1" && test -r "$1" || { printf 'FAIL: cannot read %s\n' "$1" >&2; return 1; }
  if command -v sha384sum >/dev/null 2>&1; then
    sha384sum "$1" | awk 'NR == 1 && tolower($1) ~ /^[0-9a-f]{96}$/ { print tolower($1); ok = 1 } END { if (!ok) exit 1 }'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 384 "$1" | awk 'NR == 1 && tolower($1) ~ /^[0-9a-f]{96}$/ { print tolower($1); ok = 1 } END { if (!ok) exit 1 }'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha384 "$1" | awk 'NR == 1 && tolower($NF) ~ /^[0-9a-f]{96}$/ { print tolower($NF); ok = 1 } END { if (!ok) exit 1 }'
  else
    printf 'FAIL: need sha384sum, shasum, or openssl in PATH\n' >&2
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

Choose the signature verifier that matches the capability check above (both options fail closed without closing your interactive shell):

- **If local `openssl` lacks ML-DSA-87**, verify with an **independently trusted verifier** — OpenSSL 3.5+ on another host, a separately installed and previously verified `TRUSTED_HGY` executable, or `cargo run --locked -p hgy -- verify-release` built from a source checkout whose commit and `RELEASE_SIGNING_KEY.pub` you authenticated independently. Set `TRUSTED_HGY` to a separate absolute path from `command -v hgy` (`-ef` and string equality are refused), never running an unverified installed binary to audit itself and never choosing a verifier commit from an unverified `HGY-PROVENANCE.json`. Pass explicit `--file` flags for every downloaded asset (for earlier releases, `0.1.10` and earlier, see the self-contained section below):

```sh
TRUSTED_HGY="/path/to/independently-verified-hgy"   # separate absolute path
SIG_OK=0
ASSETS_OK=0
(
  set -eu
  test -n "${WORK_DIR:-}" && test -d "$WORK_DIR"
  test -n "${TARGET:-}" || { printf 'FAIL: TARGET is empty\n' >&2; exit 1; }
  INSTALLED_HGY="$(command -v hgy || true)"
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
)
rc=$?
if [ "$rc" -eq 0 ]; then
  SIG_OK=1
  printf 'OK: signature verified via separate trusted binary %s\n' "$TRUSTED_HGY"
else
  SIG_OK=0
  ASSETS_OK=0
  printf 'FAIL: ML-DSA-87 verification failed — aborting\n' >&2
fi
```

- **If local `openssl` supports ML-DSA-87 (OpenSSL 3.5+)**, check the downloaded public key against the pinned fingerprint, convert it to SubjectPublicKeyInfo DER, reconstruct the `bba-release-checksums-v1` message, and verify `SHA384SUMS.mldsa87.sig` directly without running `hgy` (see also `open/install.sh` in the repository for the pre-wrapped SPKI `PUBLIC KEY` PEM block):

```sh
SIG_OK=0
ASSETS_OK=0
(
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
  test "$(wc -c < release-pubkey.der | awk '{print $1}')" = "2614" \
    || { printf 'FAIL: invalid SPKI DER public key length\n' >&2; exit 1; }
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
)
rc=$?
if [ "$rc" -eq 0 ]; then
  SIG_OK=1
  printf 'OK: OpenSSL ML-DSA-87 signature verified (%s)\n' "%CLI_TAG%"
else
  SIG_OK=0
  ASSETS_OK=0
  printf 'FAIL: ML-DSA-87 signature check failed — aborting\n' >&2
fi
```

Next, verify every downloaded release file against the signed `SHA384SUMS` manifest (for releases with `HGY-PROVENANCE.json`, from the upcoming release *(planned)*: `RELEASE_SIGNING_KEY.pub`, `HGY-PROVENANCE.json`, and your target archive). `ASSETS_OK=1` is set **only** when both `SIG_OK=1` and every artifact digest check succeed:

```sh
ASSETS_OK=0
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
)
rc=$?
if [ "$rc" -eq 0 ] && [ "${SIG_OK:-0}" = "1" ]; then
  ASSETS_OK=1
else
  ASSETS_OK=0
  printf 'FAIL: signed manifest verification failed\n' >&2
fi
```

Once both `SIG_OK=1` and `ASSETS_OK=1` hold, inspect `HGY-PROVENANCE.json` (`schema: "hgy-provenance-v1"`):

- `version` and `open_commit`: the release tag (`%CLI_TAG%`) and authoritative 40-character commit SHA in `https://github.com/avive/hgy`.
- `cargo_lock_sha256`: SHA-256 digest of the complete `Cargo.lock` used for the build.
- `clean_source_verified`: `true` only when built from a clean committed checkout with no local edits.
- `reproducible_two_build_verified`: `true` only when two independent build passes produced identical binary SHA-384 digests matching the packaged archive.
- `rust_toolchain` and `source_date_epoch`: the pinned toolchain channel (`rust-toolchain.toml`) and deterministic archive timestamp.
- `release_pubkey_sha384`: SHA-384 digest of `RELEASE_SIGNING_KEY.pub`.
- `targets.<target>`: per-target `archive_name`, `archive_sha384`, `binary_pass1_sha384`, `binary_pass2_sha384`, and `builder_image` (`"native"`, an allowlisted `<image>@sha256:...` reference, or `"sha256:..."` for container builds).

### Earlier releases (`0.1.10` and earlier)

Earlier releases (`0.1.10` and earlier) do not publish `HGY-PROVENANCE.json` (`SHA384SUMS` lists `RELEASE_SIGNING_KEY.pub`, `SKILL.md`, `install.sh`, and the four target archives). This self-contained block checks the ML-DSA-87 signature first, verifies `RELEASE_SIGNING_KEY.pub` and the target archive against `SHA384SUMS`, extracts the `hgy` member into a private temporary directory, and compares its bytes against the installed `hgy` executable (skip Step 2 below):

```sh
TARGET="x86_64-unknown-linux-musl"   # match your platform
LEGACY_TAG="v0.1.10"                 # release tag (0.1.10 or earlier)
ASSET_DIR="${WORK_DIR:-$PWD}"        # directory containing downloaded release files
TRUSTED_HGY=""                       # set to a separate absolute hgy path if local openssl lacks ML-DSA-87
(
  set -eu
  test -n "$TARGET" || { printf 'FAIL: TARGET is empty\n' >&2; exit 1; }
  test -n "$LEGACY_TAG" || { printf 'FAIL: LEGACY_TAG is empty\n' >&2; exit 1; }
  test -d "$ASSET_DIR" || { printf 'FAIL: asset directory %s not found\n' "$ASSET_DIR" >&2; exit 1; }

  sha384_legacy() {
    test -f "$1" && test -r "$1" || { printf 'FAIL: cannot read %s\n' "$1" >&2; return 1; }
    if command -v sha384sum >/dev/null 2>&1; then
      sha384sum "$1" | awk 'NR == 1 && tolower($1) ~ /^[0-9a-f]{96}$/ { print tolower($1); ok = 1 } END { if (!ok) exit 1 }'
    elif command -v shasum >/dev/null 2>&1; then
      shasum -a 384 "$1" | awk 'NR == 1 && tolower($1) ~ /^[0-9a-f]{96}$/ { print tolower($1); ok = 1 } END { if (!ok) exit 1 }'
    elif command -v openssl >/dev/null 2>&1; then
      openssl dgst -sha384 "$1" | awk 'NR == 1 && tolower($NF) ~ /^[0-9a-f]{96}$/ { print tolower($NF); ok = 1 } END { if (!ok) exit 1 }'
    else
      printf 'FAIL: need sha384sum, shasum, or openssl in PATH\n' >&2
      return 1
    fi
  }

  ARCHIVE="hgy-${LEGACY_TAG}-${TARGET}.tar.gz"
  INSTALLED_HGY="$(command -v hgy || true)"
  case "${INSTALLED_HGY:-}" in /*) ;; *) printf 'FAIL: INSTALLED_HGY (%s) must be an absolute path\n' "${INSTALLED_HGY:-}" >&2; exit 1 ;; esac
  test -f "$INSTALLED_HGY" && test -x "$INSTALLED_HGY" \
    || { printf 'FAIL: %s is not a regular executable\n' "$INSTALLED_HGY" >&2; exit 1; }

  STAGE_DIR="$(mktemp -d)"
  chmod 700 "$STAGE_DIR"
  cleanup_stage() {
    rm -f "$STAGE_DIR/release-pubkey.der" "$STAGE_DIR/SHA384SUMS.mldsa87.sig.raw" "$STAGE_DIR/release-checksums-msg.bin" "$STAGE_DIR/hgy" 2>/dev/null || true
    rmdir "$STAGE_DIR" 2>/dev/null || true
  }
  trap cleanup_stage EXIT

  cd "$ASSET_DIR"

  # 1. Verify ML-DSA-87 signature on SHA384SUMS before trusting any checksum entry
  if [ -n "${TRUSTED_HGY:-}" ]; then
    case "$TRUSTED_HGY" in /*) ;; *) printf 'FAIL: TRUSTED_HGY (%s) must be an absolute path\n' "$TRUSTED_HGY" >&2; exit 1 ;; esac
    if [ "$TRUSTED_HGY" = "$INSTALLED_HGY" ] || [ "$TRUSTED_HGY" -ef "$INSTALLED_HGY" ]; then
      printf 'FAIL: TRUSTED_HGY (%s) must not match INSTALLED_HGY (%s)\n' "$TRUSTED_HGY" "$INSTALLED_HGY" >&2
      exit 1
    fi
    test -f "$TRUSTED_HGY" && test -x "$TRUSTED_HGY" \
      || { printf 'FAIL: %s is not a regular executable\n' "$TRUSTED_HGY" >&2; exit 1; }
    "$TRUSTED_HGY" verify-release \
      --version "$LEGACY_TAG" \
      --sums SHA384SUMS \
      --sig SHA384SUMS.mldsa87.sig \
      --file RELEASE_SIGNING_KEY.pub \
      --file "$ARCHIVE"
  else
    EXPECTED_PUB_SHA384="e8ea13733db663ab920e954ef5063037b06c0e1e6c17e094ae8024171f79f40fc6fc715e51e6483ae7a98467b165c8f4"
    ACTUAL_PUB_SHA384="$(sha384_legacy RELEASE_SIGNING_KEY.pub)"
    test "$ACTUAL_PUB_SHA384" = "$EXPECTED_PUB_SHA384" \
      || { printf 'FAIL: RELEASE_SIGNING_KEY.pub fingerprint mismatch (%s)\n' "$ACTUAL_PUB_SHA384" >&2; exit 1; }
    {
      printf '\060\202\012\062\060\013\006\011\140\206\110\001\145\003\004\003\023\003\202\012\041\000'
      awk '!/^[[:space:]]*(#|$|-----)/ { gsub(/[[:space:]]+/, ""); printf "%s", $0 }' RELEASE_SIGNING_KEY.pub \
        | openssl base64 -d -A
    } > "$STAGE_DIR/release-pubkey.der"
    test "$(wc -c < "$STAGE_DIR/release-pubkey.der" | awk '{print $1}')" = "2614" \
      || { printf 'FAIL: invalid SPKI DER public key length\n' >&2; exit 1; }
    openssl pkey -pubin -inform DER -in "$STAGE_DIR/release-pubkey.der" -noout \
      || { printf 'FAIL: failed to parse release-pubkey.der with OpenSSL\n' >&2; exit 1; }
    awk '{ gsub(/[[:space:]]+/, ""); printf "%s", $0 }' SHA384SUMS.mldsa87.sig \
      | openssl base64 -d -A > "$STAGE_DIR/SHA384SUMS.mldsa87.sig.raw"
    test "$(wc -c < "$STAGE_DIR/SHA384SUMS.mldsa87.sig.raw" | awk '{print $1}')" = "4627" \
      || { printf 'FAIL: invalid ML-DSA-87 signature length\n' >&2; exit 1; }
    write_u32_be() {
      printf '%b' "$(printf '\\0%03o\\0%03o\\0%03o\\0%03o' \
        $((($1 / 16777216) % 256)) $((($1 / 65536) % 256)) $((($1 / 256) % 256)) $(($1 % 256)))"
    }
    VER_LEN="$(printf '%s' "$LEGACY_TAG" | wc -c | awk '{print $1}')"
    SUMS_LEN="$(wc -c < SHA384SUMS | awk '{print $1}')"
    test "$SUMS_LEN" -gt 0 || { printf 'FAIL: empty SHA384SUMS\n' >&2; exit 1; }
    {
      printf 'bba-release-checksums-v1'
      printf '\000\000\001\001\001'
      write_u32_be "$VER_LEN"
      printf '%s' "$LEGACY_TAG"
      write_u32_be "$SUMS_LEN"
      cat SHA384SUMS
    } > "$STAGE_DIR/release-checksums-msg.bin"
    openssl pkeyutl -verify -rawin -pubin -keyform DER -inkey "$STAGE_DIR/release-pubkey.der" \
      -in "$STAGE_DIR/release-checksums-msg.bin" -sigfile "$STAGE_DIR/SHA384SUMS.mldsa87.sig.raw" \
      || { printf 'FAIL: ML-DSA-87 signature verification failed for SHA384SUMS (%s)\n' "$LEGACY_TAG" >&2; exit 1; }
  fi

  # 2. Verify RELEASE_SIGNING_KEY.pub and archive checksums (no HGY-PROVENANCE.json)
  for req in RELEASE_SIGNING_KEY.pub "$ARCHIVE"; do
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
    actual="$(sha384_legacy "$req")"
    test "$actual" = "$expected" \
      || { printf 'FAIL: SHA-384 mismatch for %s (expected %s, got %s)\n' "$req" "$expected" "$actual" >&2; exit 1; }
  done

  # 3. Extract hgy and compare byte-for-byte with the installed executable
  tar -xOzf "$ARCHIVE" "hgy-${LEGACY_TAG}-${TARGET}/hgy" > "$STAGE_DIR/hgy" \
    || { printf 'FAIL: could not extract hgy binary from %s\n' "$ARCHIVE" >&2; exit 1; }
  test -s "$STAGE_DIR/hgy" \
    || { printf 'FAIL: extracted hgy binary is empty\n' >&2; exit 1; }
  cmp -s "$INSTALLED_HGY" "$STAGE_DIR/hgy" \
    || { printf 'FAIL: installed binary %s differs from verified %s release binary\n' "$INSTALLED_HGY" "$LEGACY_TAG" >&2; exit 1; }
  printf 'OK: verified %s signature, checksums, and installed binary (%s)\n' "$LEGACY_TAG" "$INSTALLED_HGY"
)
rc=$?
if [ "$rc" -ne 0 ]; then
  printf 'FAIL: earlier-release verification failed\n' >&2
fi
```

## 2. Verify the installed `hgy` binary bytes directly

Before running the installed `hgy` binary on your system, require **both** `SIG_OK=1` and `ASSETS_OK=1`, extract the `hgy` member from the verified `.tar.gz`, and fail closed unless its bytes, the installed executable on disk, `targets.<target>.binary_pass1_sha384`, and `binary_pass2_sha384` in `HGY-PROVENANCE.json` all match:

```sh
(
  set -eu
  test "${SIG_OK:-0}" = "1" && test "${ASSETS_OK:-0}" = "1" \
    || { printf 'FAIL: both Step 1 signature and checksum verification must pass first — aborting\n' >&2; exit 1; }
  test -n "${WORK_DIR:-}" && test -d "$WORK_DIR"
  test -n "${TARGET:-}" || { printf 'FAIL: TARGET is empty\n' >&2; exit 1; }
  cd "$WORK_DIR"
  INSTALLED_HGY="$(command -v hgy || true)"
  case "${INSTALLED_HGY:-}" in /*) ;; *) printf 'FAIL: INSTALLED_HGY (%s) must be an absolute path\n' "${INSTALLED_HGY:-}" >&2; exit 1 ;; esac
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
)
rc=$?
if [ "$rc" -ne 0 ]; then
  printf 'FAIL: installed binary check failed\n' >&2
fi
```

All four values (installed binary on disk, extracted `hgy` member, `binary_pass1_sha384`, and `binary_pass2_sha384`) must be identical before proceeding. Only after those digests match is it meaningful to inspect `hgy version --json` and confirm its `build_commit` matches `open_commit`.

## 3. Reproducible builds from source

`HGY-PROVENANCE.json` records the source commit (`open_commit`), `cargo_lock_sha256`, Rust toolchain (`rust_toolchain`), `source_date_epoch`, and builder image digest for each target. A step-by-step rebuild-and-compare recipe is planned *(planned)*. Until then, `open/scripts/release-build.sh` is the build the release uses.

## Related pages

- [`hgy verify-release`](/cli/verify-release/): offline ML-DSA-87 signature and SHA-384 verification command.
- [Quickstart: install the CLI](/start/quickstart/#install-the-cli): Homebrew, signed installer trust model, and first-install verification.
- [Tech stack and architecture](/start/tech-stack/): workspace crates, pinned dependencies, and release build pipeline.
