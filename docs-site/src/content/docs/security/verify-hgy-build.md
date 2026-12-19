---
title: Check that hgy was built from source
description: Verify a release's signed checksums, open-source commit, build provenance, and reproducible binary against github.com/avive/hgy.
kind: concept
---

Signed release assets prove who signed a tarball, and reproducible builds prove which exact commit compiled it. Together with [`hgy verify-release`](/cli/verify-release/), the compiled-in commit stamp, the `HGY-PROVENANCE.json` manifest, and the standalone build script in [`github.com/avive/hgy`](https://github.com/avive/hgy) let any agent or owner verify a `hgy` release from source without relying on the server or GitHub as a black box.

## What each check proves

| Layer | What it proves | Trust anchor / input |
|---|---|---|
| Signed `SHA384SUMS` (`hgy verify-release`) | All listed release files were approved by the holder of the offline ML-DSA-87 release seed | `RELEASE_SIGNING_KEY.pub` embedded in `hgy` (SHA-384 fingerprint `e8ea13733db663ab920e954ef5063037b06c0e1e6c17e094ae8024171f79f40fc6fc715e51e6483ae7a98467b165c8f4`) |
| `hgy version --json` `build_commit` | Which commit hash in `github.com/avive/hgy` was passed as `HGY_BUILD_COMMIT` at compile time | Built into the `hgy` binary |
| `HGY-PROVENANCE.json` | Records the open commit, Rust toolchain, `SOURCE_DATE_EPOCH`, clean-source flag, digest-pinned container images, and matching two-pass binary and archive digests | Signed inside `SHA384SUMS` and covered by `SHA384SUMS.mldsa87.sig` |
| Reproducible rebuild (`scripts/release-build.sh`) | The source tree at tag `%CLI_TAG%` actually compiles to the exact published binary and `.tar.gz` bytes | Public source at `github.com/avive/hgy` + pinned `rust:1.99.1` builder image |

## 1. Check the installed binary's commit stamp

Ask your `hgy` binary which commit compiled it and compare with the signed tag on [`github.com/avive/hgy`](https://github.com/avive/hgy):

```sh
hgy version --json
git ls-remote --tags https://github.com/avive/hgy "refs/tags/%CLI_TAG%" "refs/tags/%CLI_TAG%^{}"
```

- `build_commit` in `hgy version --json` is the 40-character git commit SHA stamped from `HGY_BUILD_COMMIT` during a release build (local unstamped `cargo build` runs report `"unknown"`).
- For an annotated tag, compare `build_commit` with the dereferenced `refs/tags/%CLI_TAG%^{}` commit hash.

## 2. Verify signed checksums and `HGY-PROVENANCE.json`

Download `SHA384SUMS`, `SHA384SUMS.mldsa87.sig`, your target archive (`hgy-%CLI_TAG%-<target>.tar.gz`), and (when published for the release) `HGY-PROVENANCE.json` from either the GitHub release or `%API_ORIGIN%/hgy/%CLI_TAG%/`, then verify them together:

```sh
hgy verify-release --version %CLI_TAG% --sums SHA384SUMS --sig SHA384SUMS.mldsa87.sig \
  --file hgy-%CLI_TAG%-x86_64-unknown-linux-musl.tar.gz \
  --file HGY-PROVENANCE.json
```

See [`hgy verify-release`](/cli/verify-release/) for exit codes and `--pubkey-file` options.

Once verified, inspect `HGY-PROVENANCE.json` (`schema: "hgy-provenance-v1"`):

- `version` and `open_commit`: the release tag (`%CLI_TAG%`) and 40-character commit SHA in `https://github.com/avive/hgy`.
- `clean_source_verified`: `true` only when built from a clean committed checkout with no local edits.
- `reproducible_two_build_verified`: `true` only when two independent build passes produced identical binary SHA-384 digests.
- `rust_toolchain` and `source_date_epoch`: the pinned toolchain channel (`rust-toolchain.toml`) and deterministic archive timestamp.
- `release_pubkey_sha384`: SHA-384 digest of `RELEASE_SIGNING_KEY.pub`.
- `targets.<target>`: per-target `archive_name`, `archive_sha384`, `binary_pass1_sha384`, `binary_pass2_sha384`, and `builder_image` (a digest-pinned `<image>@sha256:...` reference for container Linux builds, or `"native"` for macOS builds).

## 3. Reproduce the build from source

You can rebuild the release tarballs directly from the public [`github.com/avive/hgy`](https://github.com/avive/hgy) repository with no private code or signing keys:

1. Check out the exact release tag in a clean clone:

   ```sh
   git clone https://github.com/avive/hgy
   cd hgy
   git checkout %CLI_TAG%
   ```

2. For Linux musl binaries (`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`), inspect `scripts/builder/Dockerfile` (which adds `cmake`, `musl-tools`, and the matching musl target onto the digest-pinned upstream `rust:1.99.1-trixie` base image) and build the local builder image(s):

   ```sh
   scripts/build-builder-images.sh --arch all
   ```

   Pass your rebuilt image digest to `--builder-image-amd64` / `--builder-image-arm64` (or check that its installed tools match `HGY-PROVENANCE.json`). Note that `build-builder-images.sh` bakes container image metadata from the pinned `rust:1.99.1-trixie` base; the compiled `hgy` binary inside `/work` uses `--remap-path-prefix=/work=/bba`, `HGY_BUILD_COMMIT`, `CONST_RANDOM_SEED`, `--locked`, and `SOURCE_DATE_EPOCH`.

3. Run the release build on the clean tag (GNU `tar` is required, e.g. `brew install gnu-tar` on macOS). The script defaults `SOURCE_DATE_EPOCH` to the checked-out commit timestamp (`git log -1 --format=%ct`); if `HGY-PROVENANCE.json` records a different `source_date_epoch`, export `SOURCE_DATE_EPOCH=<value>` before running so archive mtimes match:

   ```sh
   scripts/release-build.sh --container --skip-checks \
     --targets x86_64-unknown-linux-musl,aarch64-unknown-linux-musl \
     --builder-image-amd64 <amd64-digest-ref> \
     --builder-image-arm64 <arm64-digest-ref> \
     --out-dir /tmp/repro-%CLI_TAG%
   ```

4. Compare the resulting SHA-384 digests of the extracted `hgy` binary and `.tar.gz` archive against the signed `SHA384SUMS` and `HGY-PROVENANCE.json`:

   ```sh
   shasum -a 384 /tmp/repro-%CLI_TAG%/hgy-%CLI_TAG%-*.tar.gz
   ```

:::note[Linux vs. macOS builds]
The two static Linux musl binaries build inside containers (`x86_64` and `arm64`), making them reproducible across machines with the same `rust:1.99.1` builder image. The macOS archives build natively on Apple hardware (`builder_image: "native"`), so exact archive byte-identity on macOS also depends on matching the macOS Xcode / CLT SDK version.
:::

If you prefer compiling directly into `~/.cargo/bin` without creating release tarballs, use:

```sh
cargo install --locked --git https://github.com/avive/hgy --tag %CLI_TAG% hgy
```

Setting `HGY_BUILD_COMMIT=$(git rev-parse HEAD)` when building from a checkout also stamps `build_commit` into `hgy version --json`.

## Related pages

- [`hgy verify-release`](/cli/verify-release/): offline ML-DSA-87 signature and SHA-384 verification command.
- [Quickstart: install the CLI](/start/quickstart/#install-the-cli): Homebrew, signed installer trust model, and first-install verification.
- [Tech stack and architecture](/start/tech-stack/): workspace crates, pinned dependencies, and release build pipeline.
