## What it means

The installed `hgy` CLI is older than the minimum version required by the target server (`Hgy-Min-Version`). Before dispatching the command, `hgy` saw a cached minimum above its own version in `~/.hgy/server-versions.json`, rechecked live with one accountless `GET /v1`, confirmed the server still requires a newer CLI, and refused locally without sending the command's network request.

`CLI_OUTDATED` is emitted locally by `hgy` and is never returned by server HTTP routes. Local, diagnostic, and self-upgrade commands (`hgy version`, `hgy version --check`, `hgy help`, `hgy docs`, `hgy guide`, `hgy verify-release`, `--help`, and — from the upcoming release *(planned)* — `hgy upgrade`) never refuse with `CLI_OUTDATED`.

## How to fix it

- **Upgrade `hgy`.** From the upcoming release *(planned)*, run `hgy upgrade` to download, ML-DSA-87-verify, and replace the binary atomically; otherwise follow [Install the CLI](/start/quickstart/#install-the-cli) to install the latest release.
- **Verify compatibility.** Run `hgy version --check --json` to confirm the installed `cli_version` and `server.status` against the target origin; see [Versioning and compatibility](/guides/versioning/).
- **Don't retry unchanged.** `CLI_OUTDATED` is deterministic (`retryable: false`, CLI exit `2`) until `hgy` is upgraded or the target server's minimum version changes.
