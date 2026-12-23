#!/bin/sh
# One-shot cargo-nextest setup script: gives each test run a private sandbox HOME.
#
# Why: hgy keeps per-user state under $HOME (`~/.hgy/server-versions.json`, `last-error.json`,
# `spend-ledger.json`, the default keystore). Tests spawn hgy in about 700 places, so without this,
# every run wrote loopback test origins into the developer's real `~/.hgy`. Every test process
# inherits the variables this script publishes, so every spawned hgy (and in-process client code)
# sees the sandbox instead of the real home folder.
#
# The sandbox is per RUN, not per test: tests in one run share it, as they used to share the real
# home. A test that writes HOME state it must not share uses `common::isolated_home()`.
#
# Safety invariants:
# - Fails closed when a variable that points hgy at a real account or server is set in the
#   caller's environment: a setup script can set variables but cannot unset them.
# - Creates a private `0700` per-iteration directory and a marker naming the run and owning PID
#   (unique per invocation so `cargo nextest run --stress-count` iterations do not collide).
# - Reaps only earlier sandboxes that carry our marker, are owned by this UID, and whose recorded
#   PID is confirmed gone. No age-based deletion.
#
# Outside nextest (no `NEXTEST_ENV`) the script prints the directory instead.
# The same script lives in both workspaces' `.config/` (root and `open/`); keep the two copies identical.
set -eu
umask 077

ENV_FILE="${NEXTEST_ENV:-}"

for var in HGY_PASSPHRASE HGY_PASSPHRASE_FILE HGY_KEYSTORE HGY_MLS_STATE HGY_SERVER \
    HGY_USE_KEYCHAIN HGY_HOOKS_CONFIG HGY_DOC_KEY_FILE HGY_DOC_KEY_HEX HGY_TLS_CA_FILE \
    HGY_TLS_PROFILE HGY_HOME; do
    eval "value=\${$var:-}"
    if [ -n "$value" ]; then
        echo "test-home: $var is set in your environment; tests must not use a real account. Unset it, then rerun (unset $var)." >&2
        exit 1
    fi
done

BASE="${TMPDIR:-/tmp}"
BASE="${BASE%/}"
UID_NUM="$(id -u)"
OWNER_PID="${PPID:-$$}"
RUN="${NEXTEST_RUN_ID:-pid$$}"
MARKER_NAME=".hg-test-home"

# Reap earlier sandboxes of this UID whose owning nextest process is confirmed gone.
for old in "$BASE"/hg-test-home."$UID_NUM".*; do
    [ -d "$old" ] && [ ! -L "$old" ] || continue
    [ -f "$old/$MARKER_NAME" ] || continue
    [ "$(stat -f %u "$old" 2>/dev/null || stat -c %u "$old" 2>/dev/null)" = "$UID_NUM" ] || continue
    old_pid="$(sed -n 's/^owner_pid=\([0-9][0-9]*\)$/\1/p' "$old/$MARKER_NAME")"
    [ -n "$old_pid" ] || continue
    kill_err="$(LC_ALL=C kill -0 "$old_pid" 2>&1)" && continue
    case "$kill_err" in
        *"No such process"*) rm -rf "$old" ;;
        *) ;;
    esac
done

DIR="$(mktemp -d "$BASE/hg-test-home.$UID_NUM.$RUN.XXXXXX")"
chmod 700 "$DIR"
mkdir -m 700 "$DIR/.config" "$DIR/.cache" "$DIR/.local" "$DIR/.local/state" "$DIR/.local/share"
printf 'run=%s\nowner_pid=%s\nuid=%s\n' "$RUN" "$OWNER_PID" "$UID_NUM" > "$DIR/$MARKER_NAME"

if [ -n "$ENV_FILE" ]; then
    {
        printf 'HOME=%s\n' "$DIR"
        printf 'XDG_CONFIG_HOME=%s\n' "$DIR/.config"
        printf 'XDG_CACHE_HOME=%s\n' "$DIR/.cache"
        printf 'XDG_STATE_HOME=%s\n' "$DIR/.local/state"
        printf 'XDG_DATA_HOME=%s\n' "$DIR/.local/share"
        # Clear any inherited proxy variables so non-proxy tests never talk to a host proxy;
        # leave unset variables unset so proxy-reason checks still distinguish unset vs empty.
        for var in HTTPS_PROXY https_proxy ALL_PROXY all_proxy NO_PROXY no_proxy HTTP_PROXY http_proxy; do
            eval "is_set=\${$var+x}"
            if [ -n "$is_set" ]; then
                printf '%s=\n' "$var"
            fi
        done
    } >> "$ENV_FILE"
else
    printf '%s\n' "$DIR"
fi
