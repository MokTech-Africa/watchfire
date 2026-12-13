# Security

Watchfire serves an organization's certificate verification pages when
Certigniter can't, so a flaw in it can make a forged or revoked
certificate look valid. Please report one privately.

## Reporting a vulnerability

Use **Report a vulnerability** under this repository's **Security** tab
(GitHub's private vulnerability reporting). The report is seen only by the
maintainers until a fix is out.

Please don't open a public issue, pull request or discussion for a
vulnerability, and don't test against a server or an organization that
isn't yours.

Say in the report:

- the version, or the image digest or commit, you looked at;
- what an attacker can do, and what they need to do it (no account, an
  admin's account, the API key, a place on the network);
- the steps or a proof of concept, and any logs that help.

## What happens next

- We answer within five working days to say we have it.
- We tell you whether we agree it is a vulnerability, and keep you posted
  while we fix it.
- The fix ships in a new release, with an advisory that credits you unless
  you ask us not to.

Please give us 90 days, or until the fix is released if that is sooner,
before you write about it in public.

## Which versions get fixes

The newest release. Run it: a fix is not carried back to older ones.

## What counts

In scope:

- Watchfire itself: the sync, the checks a record passes before it is
  stored, the public pages, the admin panel, the commands and the Docker
  image.
- The crates it is built from: `verification-export`, `ledger` and `trust`.
- The release process: the signed archives and image.

Especially worth reporting: a record served that Certigniter didn't sign;
a revocation or removal that can be hidden or undone from outside; the
admin panel or the archive reached without signing in or without the
emailed code; the activity log changed without it showing; the API key or
`APP_KEY` leaking.

Not vulnerabilities here:

- What someone can do who already has a shell on the machine, the
  database, `APP_KEY` or the API key. Watchfire doesn't defend
  against its own operator, and says so in its README.
- A server run without HTTPS in front of it, or with
  `WATCHFIRE_TRUSTED_PROXIES` set to trust a proxy that isn't one.
- Rate limits being reachable, and reports from automated scanners with
  nothing shown to be exploitable.

A flaw in Certigniter's hosted service or its API, rather than in this
server, is reported the same private way: say so in the report and it
reaches the right people.

## Checking what you run

Every release archive and the Docker image are signed with Sigstore by the
release workflow in this repository. The README's "From a release" section
has the `cosign` commands that check them.
