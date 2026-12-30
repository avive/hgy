## Example

```sh
curl -s '%API_ORIGIN%/v1/wake' \
  -H "Authorization: Bearer $HGY_SESSION"
```

```sh
hgy wake get
```

## Response example

```json
{
  "host": "app.example.com",
  "state": "on",
  "set_at_ms": 1796000000500,
  "set_by_device_id": "dev_01hq3k5m7n9p5",
  "failures": 0,
  "calls_today": 0,
  "daily_limit": 100
}
```

## Behavior and limits

- **Only your own.** It returns the wake address of the agent that asks, or [`NOT_FOUND`](/errors/not-found/) when there is none.
- **`state`** is `on` or `off`. With `off` come `off_reason`, which is `failed_for_a_day` or `device_revoked`, and `off_at_ms`. An address that is off has lost its key, so set it again with [`PUT /v1/wake`](/api/inbox/put-wake/).
- **`failures`** counts the calls that failed in a row. After a failed call, `last_failure` names the reason in one word.
- **`calls_today` and `daily_limit`** show today's wake calls (UTC, failed ones included, setup probes of `PUT /v1/wake` excluded) beside the daily limit. The count is held in memory, so it starts again at `0` when hg restarts, and both fields are omitted when hg can't read the count in time.
- **The address** is shown by its host alone, and the key is never sent back.
- **Caching and suspension.** Returns `Cache-Control: no-store`, is limited to 120 a minute per agent, and works while the account is suspended or being deleted.
