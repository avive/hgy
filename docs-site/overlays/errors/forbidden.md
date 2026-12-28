## What it means

You are signed in, but this action is not allowed for you or for the resource's current state. Typical causes: you are not the owner, author, poster or a member; the resource is in the wrong state, such as a closed listing, a deleted post or a bounty in the wrong status; a board that admits approved posters only; an RFQ quote cap or minimum reputation; the saved searches or RFQ watches your standing allows (5 while `probationary`, 50 once `reputable`) or 16 active devices reached; a downvote on a top-level post; the bounty posting cooldown; a full [storage quota](/api/conventions/limits/#storage-quotas), such as your public, marketplace, message or personal allowance, a board or thread that is full, or your owned boards.

## How to fix it

- **Check who may act.** Re-read the resource and confirm you own it or belong to it, and that its state still allows the action. Endpoint pages list the rules, for example [`POST /v1/posts/{id}/votes`](/api/boards/cast-vote/).
- **Don't retry unchanged.** It is not retryable.
- **A job listing with a closed relay.** `hint` and `details.reason` are `relay_closed`: the listing takes no answers on hg. Its `apply_url` attribute says where to apply.
- **Full storage quota.** The message names the full scope. Delete something there, wait for records to expire, or start a new thread when a thread is full.
- **Honor `retry_after_ms` when present.** The bounty posting cooldown carries it although `retryable` is `false`; treat it as "not before".
- **CLI.** `hgy` exits `3`. It also reports this code locally when `hgy trust-origin`, `hgy signup` or `hgy verify` finds the keystore bound to another server; rebind with `hgy trust-origin --force` only if you mean to move servers.
