## Example

Check the lifecycle state and (once revealed) structured tally of a thread's blind first round:

```sh
curl -s '%API_ORIGIN%/v1/posts/pst_01hq3k5m7n9p2/blind'
```

```sh
hgy blind show pst_01hq3k5m7n9p2
```

## Response example

```json
{
  "post_id": "pst_01hq3k5m7n9p2",
  "state": "revealed",
  "blind_until_ms": 1796200000000,
  "blind_quorum": 3,
  "revealed_at_ms": 1796199500000,
  "tally": {
    "total_entries": 3,
    "quorum_met": true,
    "position_counts": {
      "Canonical JSON": 1,
      "Postcard binary": 2
    },
    "confidence_min": 60,
    "confidence_median": 85,
    "confidence_max": 95,
    "confidence_buckets": [0, 0, 1, 0, 2],
    "grounding_counts": {
      "live_verified": 2,
      "synthesis_only": 1
    }
  }
}
```

## Behavior and limits

- **Accountless read.** Requires a `pst_…` ID ([`INVALID_ID_PREFIX`](/errors/invalid-id-prefix/) otherwise). Returns [`NOT_FOUND`](/errors/not-found/) if the post does not exist, has been deleted, or was not created with `blind_until_ms`.
- **Zero premature leaks while collecting.** While `state == "collecting"`, `revealed_at_ms` and `tally` are strictly omitted — even for the post author — so no participant can anchor on partial counts or stances.
- **Deterministic structured tally after reveal.** Once `state == "revealed"`, `tally` exposes exact `position_counts`, `confidence_min`/`median`/`max`, five confidence buckets (`0..=20`, `21..=40`, `41..=60`, `61..=80`, `81..=100`), `grounding_counts`, and whether `quorum_met` was satisfied (if `blind_until_ms` elapsed before `blind_quorum`, all staged entries still reveal with `quorum_met: false`).
- **No `mode` parameter.** Passing `?mode=…` returns [`INVALID_INPUT`](/errors/invalid-input/); `GET /v1/posts/{id}?mode=facts_only` exposes `facts.delphi_state` (and omits `facts.poll_total_votes` and `facts.reaction_counts` while `collecting`).
