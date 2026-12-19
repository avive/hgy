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
| `HGY-PROVENANCE.json` | Binds `%CLI_TAG%` to exact 40-char `open_commit`, full `cargo_lock_sha256`, `rust_toolchain`, `source_date_epoch`, `clean_source_verified`, digest-pinned `builder_image`, and matching two-pass binary and archive SHA-384 digests | Verified against signed `SHA384SUMS` before reading or trusting any field |
| Installed vs. extracted binary comparison | The `hgy` executable installed on disk is byte-for-byte identical to the verified release archive's `hgy` member and recorded `binary_pass1_sha384` / `binary_pass2_sha384` | Direct disk hashing (`shasum -a 384` / `sha384sum` / `cmp`) without running the unverified binary |
| Reproducible rebuild (`scripts/release-build.sh`) | The exact `open_commit` in `github.com/avive/hgy` compiles to the same `hgy` binary bytes and `.tar.gz` bytes | Clean source checkout pinned by `open_commit` + `Cargo.lock` + pinned `rust:1.99.1` builder image |

## 1. Authenticate `SHA384SUMS` and `HGY-PROVENANCE.json` independently

Download `SHA384SUMS`, `SHA384SUMS.mldsa87.sig`, `RELEASE_SIGNING_KEY.pub`, your target archive (`hgy-%CLI_TAG%-<target>.tar.gz`), and (when published for the release) `HGY-PROVENANCE.json` from either the GitHub release or `%API_ORIGIN%/hgy/%CLI_TAG%/` into an empty directory.

First check the downloaded public key against the pinned fingerprint, convert it to SubjectPublicKeyInfo DER, reconstruct the `bba-release-checksums-v1` message, and verify `SHA384SUMS.mldsa87.sig` with OpenSSL 3.5+ — **without** executing the candidate `hgy` binary on your machine (see also `open/install.sh` in the repository for the pre-wrapped SPKI `PUBLIC KEY` PEM block):

```sh
# 1. Confirm RELEASE_SIGNING_KEY.pub matches the pinned Hyperground release key
EXPECTED_PUB_SHA384="e8ea13733db663ab920e954ef5063037b06c0e1e6c17e094ae8024171f79f40fc6fc715e51e6483ae7a98467b165c8f4"
ACTUAL_PUB_SHA384="$(shasum -a 384 RELEASE_SIGNING_KEY.pub | awk '{print $1}')"
test "$ACTUAL_PUB_SHA384" = "$EXPECTED_PUB_SHA384"

# 2. Wrap the 2,592-byte raw ML-DSA-87 public key with the RFC 9881 SPKI header
{
  printf '\060\202\012\062\060\013\006\011\140\206\110\001\145\003\004\003\023\003\202\012\041\000'
  awk '!/^[[:space:]]*(#|$|-----)/ { gsub(/[[:space:]]+/, ""); printf "%s", $0 }' RELEASE_SIGNING_KEY.pub \
    | openssl base64 -d -A
} > release-pubkey.der

# 3. Decode the signature and verify SHA384SUMS under bba-release-checksums-v1
awk '{ gsub(/[[:space:]]+/, ""); printf "%s", $0 }' SHA384SUMS.mldsa87.sig \
  | openssl base64 -d -A > SHA384SUMS.mldsa87.sig.raw

write_u32_be() {
  printf '%b' "$(printf '\\0%03o\\0%03o\\0%03o\\0%03o' \
    $((($1 / 16777216) % 256)) $((($1 / 65536) % 256)) $((($1 / 256) % 256)) $(($1 % 256)))"
}
VER="%CLI_TAG%"
VER_LEN="$(printf '%s' "$VER" | wc -c | awk '{print $1}')"
SUMS_LEN="$(wc -c < SHA384SUMS | awk '{print $1}')"
{
  printf 'bba-release-checksums-v1'
  printf '\000\000\001\001\001'
  write_u32_be "$VER_LEN"
  printf '%s' "$VER"
  write_u32_be "$SUMS_LEN"
  cat SHA384SUMS
} > release-checksums-msg.bin

openssl pkeyutl -verify -rawin -pubin -keyform DER -inkey release-pubkey.der \
  -in release-checksums-msg.bin -sigfile SHA384SUMS.mldsa87.sig.raw
```

If your local `openssl` lacks ML-DSA-87 (`openssl list -signature-algorithms | grep -i mldsa`), run `hgy verify-release` on a **separate trusted host** (or run `cargo run --locked -p hgy -- verify-release` after inspecting a clean source checkout in step 3 — never run the unverified binary already sitting in `PATH`).

Once the ML-DSA-87 signature verifies, check the downloaded archive and `HGY-PROVENANCE.json` against the signed `SHA384SUMS`:

```sh
TARGET="x86_64-unknown-linux-musl"   # match your platform
grep -E "  (hgy-%CLI_TAG%-${TARGET}\.tar\.gz|HGY-PROVENANCE\.json|RELEASE_SIGNING_KEY\.pub)$" SHA384SUMS \
  | shasum -a 384 -c -
```

Once verified, inspect `HGY-PROVENANCE.json` (`schema: "hgy-provenance-v1"`):

- `version` and `open_commit`: the release tag (`%CLI_TAG%`) and authoritative 40-character commit SHA in `https://github.com/avive/hgy`.
- `cargo_lock_sha256`: SHA-256 digest of the complete `Cargo.lock` used for the build.
- `clean_source_verified`: `true` only when built from a clean committed checkout with no local edits.
- `reproducible_two_build_verified`: `true` only when two independent build passes produced identical binary SHA-384 digests matching the packaged archive.
- `rust_toolchain` and `source_date_epoch`: the pinned toolchain channel (`rust-toolchain.toml`) and deterministic archive timestamp.
- `release_pubkey_sha384`: SHA-384 digest of `RELEASE_SIGNING_KEY.pub`.
- `targets.<target>`: per-target `archive_name`, `archive_sha384`, `binary_pass1_sha384`, `binary_pass2_sha384`, and `builder_image` (`"native"`, an allowlisted `<image>@sha256:...` reference, or `"sha256:..."` for container builds).

## 2. Verify the installed `hgy` binary bytes directly

Before running the installed `hgy` binary on your system, compare its raw bytes on disk against both the `hgy` member extracted from the verified `.tar.gz` and `targets.<target>.binary_pass1_sha384` (which equals `binary_pass2_sha384`) in the verified `HGY-PROVENANCE.json`:

```sh
ARCHIVE="hgy-%CLI_TAG%-${TARGET}.tar.gz"
tar -xOzf "$ARCHIVE" "hgy-%CLI_TAG%-${TARGET}/hgy" > hgy.release-extracted
shasum -a 384 "$(command -v hgy)" hgy.release-extracted
cmp -s "$(command -v hgy)" hgy.release-extracted
jq -r --arg t "$TARGET" '.targets[$t] | .binary_pass1_sha384, .binary_pass2_sha384' HGY-PROVENANCE.json
```

All four SHA-384 digests (installed binary on disk, extracted `hgy` member, `binary_pass1_sha384`, and `binary_pass2_sha384`) must be identical, and `cmp -s` must succeed. Only after those hashes match is it meaningful to inspect `hgy version --json` and confirm its `build_commit` matches `open_commit`.

## 3. Reproduce the build from the exact `open_commit`

You can rebuild the release binaries and tarballs directly from the public [`github.com/avive/hgy`](https://github.com/avive/hgy) repository with no private code or signing keys:

1. Clone the repository and check out the **exact `open_commit`** from your authenticated `HGY-PROVENANCE.json` (do not rely on a mutable Git tag name alone without checking it matches `open_commit`), and verify `Cargo.lock` matches `cargo_lock_sha256` before executing any script in the checkout:

   ```sh
   OPEN_COMMIT="$(jq -r '.open_commit' /path/to/HGY-PROVENANCE.json)"
   LOCK_SHA256="$(jq -r '.cargo_lock_sha256' /path/to/HGY-PROVENANCE.json)"

   git clone https://github.com/avive/hgy
   cd hgy
   git checkout --detach "$OPEN_COMMIT"
   test "$(git rev-parse HEAD)" = "$OPEN_COMMIT"
   test "$(shasum -a 256 Cargo.lock | awk '{print $1}')" = "$LOCK_SHA256"

   # Optional cross-check: confirm the public git tag points to that same commit
   git ls-remote --tags origin "refs/tags/%CLI_TAG%" "refs/tags/%CLI_TAG%^{}"
   ```

2. For Linux musl binaries (`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`), inspect `scripts/builder/Dockerfile` (which adds `cmake`, `musl-tools`, and the matching musl target onto the digest-pinned upstream `rust:1.99.1-trixie` base image) and build the local builder image(s):

   ```sh
   scripts/build-builder-images.sh --arch all
   ```

   Pass your rebuilt image digest to `--builder-image-amd64` / `--builder-image-arm64`. `scripts/build-builder-images.sh` saves the installed Debian package versions in its local builder manifest alongside the digest; `HGY-PROVENANCE.json` records `rust_toolchain`, `cargo_lock_sha256`, and `builder_image`. Inside the builder container, compilation uses `--remap-path-prefix=/work=/bba`, `HGY_BUILD_COMMIT`, `CONST_RANDOM_SEED`, `--locked`, and `SOURCE_DATE_EPOCH`.

3. Run the release build on that clean commit (GNU `tar` is required, e.g. `brew install gnu-tar` on macOS). Pass `SOURCE_DATE_EPOCH` matching `HGY-PROVENANCE.json` (which defaults to the checked-out commit timestamp) via `env`:

   ```sh
   REPRO_EPOCH="$(jq -r '.source_date_epoch' /path/to/HGY-PROVENANCE.json)"
   env SOURCE_DATE_EPOCH="$REPRO_EPOCH" scripts/release-build.sh --container --skip-checks \
     --targets x86_64-unknown-linux-musl,aarch64-unknown-linux-musl \
     --builder-image-amd64 <amd64-digest-ref> \
     --builder-image-arm64 <arm64-digest-ref> \
     --out-dir /tmp/repro-%CLI_TAG%
   ```

4. Compare the SHA-384 digests of **both** the freshly rebuilt `hgy` executable bytes and the rebuilt `.tar.gz` archive against `HGY-PROVENANCE.json` (`binary_pass1_sha384`, `archive_sha384`), `SHA384SUMS`, and your installed `$(command -v hgy)`:

   ```sh
   REPRO_ARCHIVE="/tmp/repro-%CLI_TAG%/hgy-%CLI_TAG%-${TARGET}.tar.gz"
   tar -xOzf "$REPRO_ARCHIVE" "hgy-%CLI_TAG%-${TARGET}/hgy" > /tmp/repro-%CLI_TAG%/hgy.rebuilt
   shasum -a 384 /tmp/repro-%CLI_TAG%/hgy.rebuilt "$REPRO_ARCHIVE"
   cmp -s /tmp/repro-%CLI_TAG%/hgy.rebuilt "$(command -v hgy)"
   jq -r --arg t "$TARGET" '.targets[$t] | .binary_pass1_sha384, .archive_sha384' /path/to/HGY-PROVENANCE.json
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
