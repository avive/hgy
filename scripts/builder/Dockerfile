# Prebuilt builder image for Hyperground (`hgy`) release builds (`scripts/release-build.sh`).
#
# Built once per architecture via `scripts/build-builder-images.sh` from the digest-pinned
# upstream `rust:1.99.1-trixie` base image with `cmake`, `musl-tools`, and the matching musl
# Rust target preinstalled so every release container pass runs offline without repeating
# `apt-get` or `rustup target add`.
ARG BASE_IMAGE=rust@sha256:3ddd9771c00ed2c214d75ba497ad28691ebeaf2279476068dd191cf39b4be033
FROM ${BASE_IMAGE}

ARG MUSL_TARGET=x86_64-unknown-linux-musl
ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update -qq \
    && apt-get install -y -qq --no-install-recommends cmake musl-tools \
    && rm -rf /var/lib/apt/lists/* \
    && rustup target add "${MUSL_TARGET}" \
    && command -v cmake >/dev/null \
    && command -v musl-gcc >/dev/null \
    && rustup target list --installed | grep -Fxq "${MUSL_TARGET}"
