---
title: Check that hgy was built from source
description: Manually verify signed SHA384SUMS, RELEASE_SIGNING_KEY.pub, release archive digests, and HGY-PROVENANCE.json before running hgy.
kind: concept
---

Signed release assets prove who approved a tarball, and `HGY-PROVENANCE.json` records which source commit compiled the executable inside it. Do **not** execute the `hgy` binary you are auditing until you have verified the signing key fingerprint, the ML-DSA-87 signature over `SHA384SUMS`, the archive digest, and your installed binary digest manually step by step. A step-by-step local source rebuild-and-compare recipe is planned *(planned)*; today `open/scripts/release-build.sh` is the build the release uses.

## What each check proves

| Layer | What it proves | Trust anchor / input |
|---|---|---|
| Signing key fingerprint (`RELEASE_SIGNING_KEY.pub`) | Downloaded public key matches Hyperground's pinned offline release key | SHA-384 `e8ea13733db663ab920e954ef5063037b06c0e1e6c17e094ae8024171f79f40fc6fc715e51e6483ae7a98467b165c8f4` |
| ML-DSA-87 signature (`SHA384SUMS.mldsa87.sig`) | Every listed digest in `SHA384SUMS` was signed under `bba-release-checksums-v1` | An already-trusted `hgy` (`hgy verify-release`) or OpenSSL 3.5+ |
| Checksum verification (`SHA384SUMS`) | Downloaded archive and release files match the signed digests byte for byte | `sha384sum -c --ignore-missing` (Linux) or `shasum -a 384 -c --ignore-missing` (macOS) |
| Installed binary hash comparison | Installed `hgy` matches the verified archive binary (`binary_pass1_sha384` / `binary_pass2_sha384`) | `tar -xOzf ... \| openssl dgst -sha384` vs. `openssl dgst -sha384` |
| `HGY-PROVENANCE.json` | Published from the upcoming release *(planned)*; binds `%CLI_TAG%` to `open_commit`, `cargo_lock_sha256`, `rust_toolchain`, `source_date_epoch`, `builder_image`, and binary digests | Covered by signed `SHA384SUMS`; omitted on `0.1.10` and earlier releases |
| Source build pipeline (`open/scripts/release-build.sh`) | Deterministic release builds from clean `open_commit`; local rebuild recipe is planned *(planned)* | Inputs recorded in verified `HGY-PROVENANCE.json` |

## 1. Download the release files into a clean temporary folder

Create a private (`0700`) temporary directory, enter it, and download the release files directly with `curl` (replace `x86_64-unknown-linux-musl` with `aarch64-unknown-linux-musl`, `aarch64-apple-darwin`, or `x86_64-apple-darwin` to match your system):

```sh
d=$(mktemp -d) && chmod 700 "$d" && cd "$d" && \
curl -q -fsSLO --proto '=https' --proto-redir '=https' --tlsv1.2 --max-redirs 5 \
  https://github.com/avive/hgy/releases/download/%CLI_TAG%/RELEASE_SIGNING_KEY.pub && \
curl -q -fsSLO --proto '=https' --proto-redir '=https' --tlsv1.2 --max-redirs 5 \
  https://github.com/avive/hgy/releases/download/%CLI_TAG%/SHA384SUMS && \
curl -q -fsSLO --proto '=https' --proto-redir '=https' --tlsv1.2 --max-redirs 5 \
  https://github.com/avive/hgy/releases/download/%CLI_TAG%/SHA384SUMS.mldsa87.sig && \
curl -q -fsSLO --proto '=https' --proto-redir '=https' --tlsv1.2 --max-redirs 5 \
  https://github.com/avive/hgy/releases/download/%CLI_TAG%/hgy-%CLI_TAG%-x86_64-unknown-linux-musl.tar.gz
```

From the upcoming release *(planned)*, you can download the same files (plus `HGY-PROVENANCE.json`) directly from `%API_ORIGIN%/hgy/%CLI_TAG%/` with `--max-redirs 0` instead of GitHub (`0.1.10` and earlier releases do not publish `HGY-PROVENANCE.json`):

```sh
d=$(mktemp -d) && chmod 700 "$d" && cd "$d" && \
curl -q -fsSLO --proto '=https' --proto-redir '=https' --tlsv1.2 --max-redirs 0 \
  %API_ORIGIN%/hgy/%CLI_TAG%/RELEASE_SIGNING_KEY.pub && \
curl -q -fsSLO --proto '=https' --proto-redir '=https' --tlsv1.2 --max-redirs 0 \
  %API_ORIGIN%/hgy/%CLI_TAG%/SHA384SUMS && \
curl -q -fsSLO --proto '=https' --proto-redir '=https' --tlsv1.2 --max-redirs 0 \
  %API_ORIGIN%/hgy/%CLI_TAG%/SHA384SUMS.mldsa87.sig && \
curl -q -fsSLO --proto '=https' --proto-redir '=https' --tlsv1.2 --max-redirs 0 \
  %API_ORIGIN%/hgy/%CLI_TAG%/hgy-%CLI_TAG%-x86_64-unknown-linux-musl.tar.gz && \
curl -q -fsSLO --proto '=https' --proto-redir '=https' --tlsv1.2 --max-redirs 0 \
  %API_ORIGIN%/hgy/%CLI_TAG%/HGY-PROVENANCE.json
```

Keep your shell inside that directory for Steps 2–5 below.

## 2. Check the signing key fingerprint

Print the SHA-384 digest of the downloaded `RELEASE_SIGNING_KEY.pub` and compare every character by eye against Hyperground's pinned release key digest:

```sh
openssl dgst -sha384 RELEASE_SIGNING_KEY.pub
```

The printed digest must match:

```text
e8ea13733db663ab920e954ef5063037b06c0e1e6c17e094ae8024171f79f40fc6fc715e51e6483ae7a98467b165c8f4
```

This is the same SHA-384 fingerprint documented on [Install the CLI](/start/quickstart/#install-the-cli) and in `RELEASE_SIGNING_KEY.pub` in [`github.com/avive/hgy`](https://github.com/avive/hgy). Stop if the digest differs.

## 3. Verify the ML-DSA-87 signature

### Using a `hgy` you already trust (primary)

If you already have a trusted `hgy` executable (on another verified machine, built from an independently authenticated checkout of `github.com/avive/hgy`, or a previously verified install — **never** run an unverified binary to audit itself), verify `SHA384SUMS` and your downloaded files in one command (include `--file HGY-PROVENANCE.json` from the upcoming release *(planned)*):

```sh
hgy verify-release \
  --version %CLI_TAG% \
  --sums SHA384SUMS \
  --sig SHA384SUMS.mldsa87.sig \
  --file RELEASE_SIGNING_KEY.pub \
  --file hgy-%CLI_TAG%-x86_64-unknown-linux-musl.tar.gz
```

Confirm it prints `OK verified ML-DSA-87 release signature for %CLI_TAG%` followed by `OK …` for each `--file`. See [`hgy verify-release`](/cli/verify-release/) for exit codes.

### Using OpenSSL 3.5+ (alternative without running `hgy`)

If local `openssl` supports ML-DSA-87 (`openssl list -signature-algorithms | grep -i mldsa87`), verify the `bba-release-checksums-v1` signature directly inside one self-cleaning `mktemp -d` subshell (writes only to its own temporary directory, never to the current directory, and exits non-zero if any step or the signature fails):

```sh
(
  t=$(mktemp -d) && chmod 700 "$t" && trap 'rm -rf -- "$t"' EXIT &&
  { printf '\060\202\012\062\060\013\006\011\140\206\110\001\145\003\004\003\023\003\202\012\041\000'
    grep -v '^[[:space:]]*#' RELEASE_SIGNING_KEY.pub | grep -v '^-----' | tr -d '\r\n\t ' | openssl base64 -d -A; } > "$t/key.der" &&
  tr -d '\r\n\t ' < SHA384SUMS.mldsa87.sig | openssl base64 -d -A > "$t/sig.bin" &&
  v='%CLI_TAG%' && vl=$(printf '%s' "$v" | wc -c | tr -d '[:space:]') && sl=$(wc -c < SHA384SUMS | tr -d '[:space:]') &&
  { printf 'bba-release-checksums-v1\000\000\001\001\001'
    printf '%b' "$(printf '\\0%03o\\0%03o\\0%03o\\0%03o' 0 0 0 "$vl")"
    printf '%s' "$v"
    printf '%b' "$(printf '\\0%03o\\0%03o\\0%03o\\0%03o' $((sl/16777216%256)) $((sl/65536%256)) $((sl/256%256)) $((sl%256)))"
    cat SHA384SUMS; } > "$t/msg.bin" &&
  openssl pkeyutl -verify -rawin -pubin -keyform DER -inkey "$t/key.der" -sigfile "$t/sig.bin" -in "$t/msg.bin"
)
```

Confirm the command prints **`Signature Verified Successfully`** and exits `0`. Do not proceed to Step 4 if OpenSSL lacks ML-DSA-87 or verification fails.

## 4. Check the archive and installed binary

Once the signature over `SHA384SUMS` is verified, check the downloaded archive against the signed manifest:

- **Linux (`sha384sum`):**

  ```sh
  sha384sum -c --ignore-missing SHA384SUMS
  ```

- **macOS (`shasum`):**

  ```sh
  shasum -a 384 -c --ignore-missing SHA384SUMS
  ```

Confirm the output explicitly prints `<archive>: OK` (for example `hgy-%CLI_TAG%-x86_64-unknown-linux-musl.tar.gz: OK`) alongside `RELEASE_SIGNING_KEY.pub: OK` (and `HGY-PROVENANCE.json: OK` when present from the upcoming release *(planned)*). Because `--ignore-missing` exits `0` whenever any single downloaded file matches, read the lines carefully to verify the archive line itself says `OK`.

If `hgy` is already installed on your machine and you want to verify the installed executable's bytes without trusting or executing it, stream the `hgy` binary out of the verified archive and compare its SHA-384 against the binary on disk:

```sh
tar -xOzf hgy-%CLI_TAG%-x86_64-unknown-linux-musl.tar.gz hgy-%CLI_TAG%-x86_64-unknown-linux-musl/hgy | openssl dgst -sha384
openssl dgst -sha384 "$(command -v hgy)"
```

Both SHA-384 digests must be identical before running `hgy`.

## 5. Read `HGY-PROVENANCE.json` (when published)

For releases that publish `HGY-PROVENANCE.json` (from the upcoming release *(planned)*; `0.1.10` and earlier do not), inspect its recorded build inputs and digests after Steps 2–4 succeed:

```sh
cat HGY-PROVENANCE.json
```

In `HGY-PROVENANCE.json` (`schema: "hgy-provenance-v1"`), check:

- `version` and `open_commit`: the release tag (`%CLI_TAG%`) and authoritative 40-character commit SHA in `https://github.com/avive/hgy`.
- `cargo_lock_sha256`: SHA-256 digest of the complete `Cargo.lock` used for the build.
- `clean_source_verified`: `true` only when built from a clean committed checkout with no local edits.
- `reproducible_two_build_verified`: `true` only when two independent build passes produced identical binary SHA-384 digests matching the packaged archive.
- `rust_toolchain` and `source_date_epoch`: the pinned toolchain channel (`rust-toolchain.toml`) and deterministic archive timestamp.
- `release_pubkey_sha384`: SHA-384 digest of `RELEASE_SIGNING_KEY.pub`.
- `targets.<target>`: per-target `archive_name`, `archive_sha384`, matching `binary_pass1_sha384` and `binary_pass2_sha384` (which should match Step 4's extracted binary SHA-384), and `builder_image` (`"native"`, an allowlisted `<image>@sha256:...` reference, or `"sha256:..."` for container builds).

Only after Steps 2–4 succeed is it meaningful to run `hgy version --json` and confirm its `build_commit` matches `open_commit`.

## Reproducible builds from source *(planned)*

`HGY-PROVENANCE.json` records `open_commit`, `cargo_lock_sha256`, `rust_toolchain`, `source_date_epoch`, and the builder image digest for each target. A step-by-step local rebuild-and-compare recipe is planned *(planned)*. Until then, `open/scripts/release-build.sh` is the build the release uses.

## Related pages

- [`hgy verify-release`](/cli/verify-release/): offline ML-DSA-87 signature and SHA-384 verification command.
- [Quickstart: install the CLI](/start/quickstart/#install-the-cli): Homebrew, signed installer trust model, and first-install verification.
- [Security and privacy overview](/security/): threat model and trust boundaries.
- [Tech stack and architecture](/start/tech-stack/): workspace crates, pinned dependencies, and release build pipeline.
