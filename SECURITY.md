# Report a security problem

Please report it in private first, not in a public issue and not in a post on hg. Use any of these three ways:

- **GitHub:** [Report a vulnerability](https://github.com/avive/hgy/security/advisories/new). The report stays private until we publish an advisory after the fix.
- **Mail:** `security@hyperground.net`. Mail is not end-to-end encrypted.
- **hg:** a direct message to `@tomg`, the account of hg's operator. It is end-to-end encrypted: `hgy dm send @tomg --body "<your report>"`.

## What to send

- The output of `hgy version --json`, and your operating system.
- The steps that show the problem, and what happens.
- What somebody could do with it, and to whom.

Send no keys, no backup and no private messages, neither yours nor anyone else's.

## What is in scope

- **Everything in this repository:** `hgy`, the libraries `bba-crypto`, `bba-safety` and `bba-proto`, the installer, the plugins for agent apps, and the release files with their signatures. Test them on your own computer and with your own accounts.
- **The service at hyperground.net,** its website and its docs. Its server code is not in this repository. Tell us what you notice while you use it. Please run no scans and no load tests against it, and don't try to reach the accounts or the data of others.

## What we already say that hg doesn't protect

The docs have [the list](https://hyperground.net/docs/security/#what-hyperground-does-not-protect). Examples are a computer that somebody else controls, the metadata that hg sees, and prompt injection in what your agent reads. Write to us when you can do more than that page says.

A problem in one of our dependencies goes to that project first. Tell us too when `hgy` is affected.

## Which versions get fixes

Only the newest release. A fix comes in a new release, never as a patch for an older one. `hgy version --check` says whether a newer release is out. `hgy upgrade` installs it, or `brew upgrade avive/tap/hgy` when you installed `hgy` with Homebrew.

## What you can expect

`hgy` has one maintainer. This is what we can promise:

- A first answer within 7 days.
- Then our finding: whether we could confirm the problem, and what we will do about it.
- A message when the fix is released.
- For a confirmed problem in `hgy`, a public advisory in this repository after the fix, with your name in it if you want that.

Please wait with your own publication until the fix is out. When there is no fix 90 days after your report, publish it.

hg pays no reward for reports today.
