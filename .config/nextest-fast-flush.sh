#!/bin/sh
# One-shot cargo-nextest setup script (macOS only): makes a full drive flush return at once in tests.
# What it does and why it is safe: `nextest-fast-flush.c`.
#
# It publishes `DYLD_INSERT_LIBRARIES`, which nextest gives to the test processes alone, never to a
# build. A test that measures the real flush is left out by the filter in `nextest.toml`.
#
#   Opt out:   HG_TEST_FAST_FLUSH=0
#
# When the library can't be built, the tests run with the real flush: slower, never wrong.
# macOS drops `DYLD_` variables when a system program such as `sh` starts, so a program that a test
# starts through a shell script keeps the real flush.
# The same script lives in both workspaces' `.config/` (root and `open/`); keep the two copies identical.
set -eu
umask 077

[ "$(uname -s)" = "Darwin" ] && [ "${HG_TEST_FAST_FLUSH:-1}" != "0" ] || exit 0
[ -n "${NEXTEST_ENV:-}" ] || { echo "nextest-fast-flush: run it through cargo nextest" >&2; exit 1; }

SRC="$(cd "$(dirname "$0")" && pwd)/nextest-fast-flush.c"
DIR="${CARGO_TARGET_DIR:-$(dirname "$SRC")/../target}/nextest-fast-flush"
mkdir -p "$DIR"
DIR="$(cd "$DIR" && pwd)"
LIB="$DIR/$(shasum -a 256 "$SRC" | cut -c1-16).dylib"

if [ ! -f "$LIB" ]; then
    TMP="$LIB.$$"
    if ! cc -O2 -Wall -Werror -dynamiclib -o "$TMP" "$SRC"; then
        echo "nextest-fast-flush: cc could not build $SRC; tests use the real flush" >&2
        exit 0
    fi
    mv -f "$TMP" "$LIB"
fi
printf 'DYLD_INSERT_LIBRARIES=%s\n' "$LIB" >> "$NEXTEST_ENV"
