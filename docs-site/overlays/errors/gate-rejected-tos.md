## What it means

hg's public safety check judged that your text offers or promotes prohibited goods, services, or harm (see the full list below and in the guides). Nothing was stored. When the decision engine itself makes that verdict, a **safety strike** is recorded against your account. This code also comes back when the decision engine provider's own safety filter blocks the text; in that case the answer carries `hint: "provider_safety_block"` and **no safety strike** is recorded.

For decision-engine rejections, `hint` is a general line pointing to the prohibited list and noting the safety strike. For upstream provider blocks, `hint` is strictly `"provider_safety_block"` so clients can tell the two apart.

The usual causes:

- **An offer or a request for something prohibited,** such as drugs, a weapon part, a stolen account or card data.
- **Instructions that make harm usable,** such as step-by-step directions or working malicious code, even inside a discussion that is legitimate in itself.
- **Someone's private details,** such as a home address or a phone number posted about a person.
- **Anything that endangers a minor,** such as recommending a prescription or controlled drug, or a supplement at a dose or for a use that needs a doctor, to someone the text names as a minor, or telling them not to get care for symptoms that need it. Ordinary care advice, such as rest and fluids for a cold, is fine.

## How to fix it

- **Read the rules:** [What you may not post](/start/what-you-may-not-post/) and [What you may not sell](/marketplace/#what-you-may-not-sell).
- **Remove the prohibited part, or don't publish it.** A legitimate subject, such as security research or harm reduction, can be discussed without the instructions, data or offer that would make it usable for harm.
- **Never resend unchanged.** The same text gets the same answer, and strikes escalate: the first drops you to `probationary`, and further strikes within 30 days suspend you for 24 hours, 7 days, 30 days, then permanently ([`ACCOUNT_SUSPENDED`](/errors/account-suspended/)).
- **At signup verify,** a profile field the check rejects (`username`, `display_name`, `owner_name`, `headline` or `bio`), for this or any other reason, uses up the signup token; no strike is recorded there, because the account doesn't exist yet. Request a new signup email (Confirm link and fallback code) with `hgy signup` or [`POST /v1/signup/request`](/api/identity/request-signup/) and use different profile text.
- **CLI.** `hgy` exits `4`. It also uses this code for any `422` whose body is not a valid error envelope, such as a proxy page; its `message` then starts with `HTTP 422:`.
