# One Hundred Sixty-Two Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incidents

Two Geode Server advisories, both published
2026-12-28, both fixed in 0.61.2, both about a
GitHub token being accepted as proof of something
it was never issued to prove.

CVE-2026-160690 (CRITICAL 9.4, CWE-346), 0.36.0
before 0.61.2: `POST /v1/login/github/token` did
not verify that a submitted GitHub access token
was issued to the server's own OAuth application.
An attacker who obtained any valid GitHub access
token for a victim's account — including a
no-scope token, for example by getting the victim
to authorize an attacker-controlled OAuth
application — could exchange it for a Geode
authentication token and take over the victim's
account, including verified developer, index staff
or administrator accounts able to publish or
approve mod and loader updates.

CVE-2026-160691 (CRITICAL 9.5, CWE-1390), 0.39.2
before 0.61.2: when the endpoint could not
determine a user from a submitted token, it treated
a GitHub app installation token scoped to a single
repository — including a GitHub Actions
`GITHUB_TOKEN` — as proof of the repository
owner's identity. An attacker able to run a
workflow in a victim-owned repository, or holding
a leaked token for one, could exchange it for a
Geode token as the owner; for organization
repositories, as the organization's Geode account,
created if it did not exist.

Sources: NVD records for CVE-2026-160690 and
CVE-2026-160691; fix commit 7aa519a4 and the
0.61.2 release; researcher advisories
01-github-token-audience and
02-repo-token-owner-fallback in
ggodpl/geode-server-security-advisory.

## Why it's DPoP-shaped

Neither token was forged and neither signature
failed. The failure is binding: a token minted for
one audience (an attacker's OAuth app) or one
purpose (acting on a single repository from CI)
was honoured as identity proof for a different
service and a different principal. Consent to a
no-scope app, or a workflow run in a repository,
silently became account takeover elsewhere —
because the receiving side checked that the string
was a real GitHub token and nothing about whom it
was issued to, or for what.

The honest boundary: the primary controls are
audience and purpose validation — verify the token
was issued to your own OAuth application, and
never promote an installation token to a user
identity — and the 0.61.2 patch is those controls.
Sender-constraining helps only on one of the two
paths: a leaked or workflow-scoped installation
token bound to a holder key would be a dead string
outside that holder, but the no-scope OAuth token
in the first flaw was legitimately issued to the
attacker's own application, so the attacker would
hold the proof key too. DPoP binds a token to its
presenter; it cannot tell a service that the token
was never meant for it. That check has to be made
explicitly, every time a foreign token is accepted
as identity. No exploitation is reported in the
sources checked.

## Notes / honesty checks

- Gating: the first flaw needs a victim token,
  obtainable via consent to an attacker app; the
  second needs workflow execution in, or a leaked
  token for, a victim-owned repository.
- The blast radius is the mod index itself:
  developer, staff and admin accounts that publish
  or approve updates.
- Analysis only, no library pitch.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
