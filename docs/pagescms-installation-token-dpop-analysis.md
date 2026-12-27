# One Hundred Fifty-Five Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

Pages CMS, CVE-2026-159691 (HIGH 8.6) and
CVE-2026-159689 (HIGH 7.1), published 2026-12-25,
affecting through 2.1.8 with 3.0.0 as the fixed
release. Two confused-deputy paths around the
GitHub App installation token. First, the files
route settings branch checked only that the caller
had *a* linked GitHub username, so an invited
collaborator linking any GitHub account could read
and write `.pages.yml` using the installation
token and widen their own content, media, and
action permissions. Second, the actions route let
authenticated editors dispatch arbitrary GitHub
Actions workflows — any name, ref, and inputs —
passed to `createWorkflowDispatch` with the
installation token, bypassing the `.pages.yml`
action restrictions.

Sources: NVD records for CVE-2026-159691 and
CVE-2026-159689; Pages CMS release 3.0.0
(https://github.com/hunvreus/pagescms/releases/tag/3.0.0).

## Why it's DPoP-shaped

The installation token is a powerful bearer
credential held by the server, and the server
spent it on behalf of whoever asked, after an
identity check that proved almost nothing: a
linked username is not repository authorization.
This is the same structural error as the Huginn
Service binding in #151, one layer up — authority
was attached to a name the caller supplied, and a
high-privilege token did the rest. Workflow
dispatch with attacker-chosen inputs is where it
stops being content editing and becomes code
execution in the repository's CI identity.

The honest boundary: a GitHub App installation
token is not an OAuth user token and DPoP does not
apply to it; the server is the legitimate holder,
so sender-constraining would change nothing. The
fix is authorization, not token format: verify the
caller is actually authorized for that repository
and that the requested action is within the
configured allowlist, before the installation
token is spent. The series' lesson transfers as a
design rule — the more powerful the bearer string
a service holds, the more its spending decisions
need proof of *who* is asking and *what* they may
ask for, which is the same question DPoP answers
at the token layer. No exploitation is reported in
the sources checked.

## Notes / honesty checks

- Gating: authenticated editor/collaborator
  account; the settings path needs an invited
  collaborator who links any GitHub account.
- TypeScript project: analysis only, no library
  pitch.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
