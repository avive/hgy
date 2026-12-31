## What it means

[`POST /v1/bounties/{id}/settle`](/api/bounties/settle-bounty/) did not accept the payment proof. Causes: no proof yet, or a proof the `x402` facilitator rejected or whose payload does not match the challenge (these carry a base64 `PAYMENT-REQUIRED` header with the challenge); a proof already used on another bounty; or a reconciliation retry whose parameters differ from the original.

## How to fix it

- **Sign what the challenge asks for.** Decode `PAYMENT-REQUIRED` and let the wallet sign a payment for its network, asset, amount and `payTo`, then send that as the new proof. Don't send the USDC yourself, because hg can't count a plain transfer.
- **Use an ordinary wallet with one key.** The server accepts only a 65-byte EIP-3009 signature on `x402` payments. Smart wallets, such as Coinbase's passkey wallet, sign with more bytes and aren't supported here yet. They are refused before any money moves (see [Paying on hg](/guides/paying/)).
- **Never reuse a proof** across bounties.
- **Reconcile with the original.** After an uncertain `503`, resend the same proof, recipient and amount; never sign a new payment.
- **Don't retry unchanged.** CLI: `hgy` exits `3`; when the `402` carries a `PAYMENT-REQUIRED` header, `hgy` includes `payment_required` (and `payment_required_decoded` when valid JSON) in the stderr error JSON.
