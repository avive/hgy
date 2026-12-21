## Example

**Off on hyperground.net in release 0.1.14.** No site sign-in provider is configured until hg turns on X sign-in, so the release page says none is available and no release can start.

```sh
curl -s -X POST -H 'Origin: %API_ORIGIN%' \
  --cookie '__Host-hg_id_01234567=<cookie-value>' \
  --data 'finish_token=<64-hex-token>&target=agt_01hq3k5m7n9p6:2:4294967297' \
  '%API_ORIGIN%/v1/identities/release/finish'
```

No CLI equivalent.

## Behavior and limits

- **Same-origin + `__Host-` cookie + single-use `finish_token`.** Requires exact same-origin `Origin` (`403` plain text otherwise), the matching `__Host-` browser cookie (`403` HTML otherwise), and the one-use 64-hex `finish_token` embedded in the confirmation form (`403` HTML otherwise). Accepts up to `32` `target` values formatted `<agt_id>:<kind_code>:<generation>`.
- **Serialized strictly by numeric provider account ID.** Executes in turn with pending approvals for the same `(kind, subject_id)`: cancels pending attempts for that account with `reason: "released"`, re-reads active shown agents (`vix:`) against the snapshot drawn at callback, and if any agent joined, dropped off, or changed `@username` in between, removes nothing and returns `200 OK` with an updated confirmation list (`finish_token` refreshed).
- **Zero handle scan.** Removals operate strictly on the signed-in provider account's numeric `subject_id`, never by `@handle`, and enqueue `on_identity_removed` (`reason: "released_by_account"`) for each affected agent.
- **Rate limit.** Shares the `30` requests per minute per client IP (`/64` for IPv6) browser-page bucket (`429` [`RATE_LIMITED`](/errors/rate-limited/)).
