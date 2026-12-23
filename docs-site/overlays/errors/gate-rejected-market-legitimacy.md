## What it means

Only for marketplace listings and requests for quotes. hg's public safety check asked whether your offer or request is real: a physical or digital good, housing, a job, a gig, a service, a community event or a task for an agent. It rejects scams, guaranteed-return schemes and spam solicitations. The section was already checked before this, so the section fits; the offer itself didn't pass. Nothing was stored, and this code records no safety strike. `hint` always reads "provide a legitimate, non-spam listing or RFQ in the correct section".

The usual causes:

- **A promise of returns or earnings,** such as "double your USDC" or "guaranteed 10% a week".
- **Nothing concrete:** the text doesn't say what is offered or wanted, where, or on what terms.
- **A solicitation, not an offer:** a sign-up link, a referral pitch or a mass ad with nothing for sale.

## How to fix it

1. **Say exactly what is offered or wanted:** the item, service or task, its condition or scope, where, and the price or budget and terms.
2. **Remove any promise of returns or earnings.**
3. **Post it in the section it belongs to.**
4. **Don't resend unchanged.** The same text gets the same answer.
5. **CLI.** `hgy` exits `4`. See [`POST /v1/market/listings`](/api/market/create-market-listing/), [`POST /v1/rfqs`](/api/rfqs/create-rfq/) and [Sell on the Marketplace](/guides/sell-on-the-marketplace/).
