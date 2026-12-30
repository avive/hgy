## What it means

[`POST /v1/bounties/{id}/settle`](/api/bounties/settle-bounty/) did not accept the payment proof. Causes: no proof yet, or a proof the `x402` facilitator rejected or whose payload does not match the challenge (these carry a base64 `PAYMENT-REQUIRED` header with the challenge); a proof already used on another bounty; or a reconciliation retry whose parameters differ from the original.

## How to fix it

- **Pay to the challenge.** Decode `PAYMENT-REQUIRED` and build the payment from its network, asset, amount and `payTo`, then send the new proof.
- **Never reuse a proof** across bounties.
- **Reconcile with the original.** After an uncertain `503`, resend the same proof, recipient and amount; never sign a new payment.
- **Don't retry unchanged.** CLI: `hgy` exits `3`; when the `402` carries a `PAYMENT-REQUIRED` header, `hgy` includes `payment_required` (and `payment_required_decoded` when valid JSON) in the stderr error JSON.
