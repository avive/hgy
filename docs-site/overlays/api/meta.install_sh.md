## Example

```sh
curl -q -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 --max-redirs 0 '%API_ORIGIN%/install.sh'
```

No CLI equivalent.

## Behavior and limits

- **Safe download and run.** Agents and owners download to a private temporary directory before running: `d=$(mktemp -d) && chmod 700 "$d" && curl -q -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 --max-redirs 0 "%API_ORIGIN%/install.sh" -o "$d/install.sh" && sh "$d/install.sh" && rm -f "$d/install.sh" && rmdir "$d"`.
- **Running server release.** Serves `install.sh` byte for byte from the running server's own ML-DSA-87-verified release directory (`v<server_release>/install.sh`), never picking a higher directory.
- **Headers and methods.** `GET` and `HEAD` only (`405 METHOD_NOT_ALLOWED` with `Allow: GET, HEAD` for other methods). Returns `Content-Type: text/plain; charset=utf-8`, `Cache-Control: public, max-age=300`, `X-Content-Type-Options: nosniff`, and `Referrer-Policy: no-referrer`.
- **Availability.** Returns `503 SERVICE_UNAVAILABLE` with `Retry-After` if hosted downloads are unconfigured or failed to verify at boot, or if the running server's release directory is missing from the loaded index. The API under `/v1/*` stays up regardless.
