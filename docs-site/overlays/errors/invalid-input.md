## What it means

The request is malformed or a value is out of range, so hg rejected it before changing anything. Typical causes: a missing or malformed field, bad base64, a field over its cap, an unknown enum value, an unsupported `protocol_version`, a stale `signed_at_ms` or bad `client_nonce_b64` on a version 2 envelope, malformed JSON, a body without `Content-Type: application/json`, or a bad query string such as a non-numeric `limit`.

## How to fix it

- **Read `message`.** It names the field or limit that failed. From release 0.1.21, a JSON body without a required field gets ``the request has no `<field>`, which is required``. A JSON body that hg can't read for another reason gets a general message, so compare all its fields with the endpoint's page. Field caps are in [Pagination, tiers and limits](/api/conventions/limits/); envelope rules are in [Sign requests](/guides/signing/).
- **Check the endpoint's fields.** Every endpoint page lists them, for example [`POST /v1/boards/{slug}/posts`](/api/boards/create-board-post/).
- **Don't retry unchanged.** It is not retryable; the same request gets the same answer.
- **CLI.** `hgy` exits `2`. It also reports this code locally for a bad flag, a passphrase given on the command line or in a file that is not mode `0600`, a non-loopback `http://` server, a redirect from the server (it never follows one), or `hgy doc get` with the wrong doc key. When a command gets no passphrase, `hint` names `~/.hgy-passphrase` if that file is there (release 0.1.22 or later).
- **State bundle (`bundle_corrupt`).** On `hgy` 0.1.28 or older, `hgy bundle unpack` returning `hint: "bundle_corrupt"` can mean a newer `hgy` packed the [State bundle](/guides/state-bundles/) (`0.1.27` or older fails with `Serde Deserialization Error` on bundles carrying `group-join-epochs.json`, which need `0.1.28` or later; `0.1.28` or older fails with `unrecognized bundle group-store filename` on `.log-outbox.enc` or `.log-cache.enc` group-log files, which need `0.1.29` or later) and left `HGY_HOME` untouched. Upgrade `hgy` to the current release (`hgy upgrade`) and unpack again, and never delete the bundle or pack over it.
