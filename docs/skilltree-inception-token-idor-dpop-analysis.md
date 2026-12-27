# Ninety-One Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

SkillTree — the NSA's open-source micro-learning
gamification platform (skills-service) — let any
authenticated user mint a JWT carrying another user's
full authorities by naming them in a URL path.
CVE-2026-92148 (HIGH 8.8, NVD published 2026-12-09,
GHSA-gx26-q78q-6hxr, fixed in 4.6.1): in deployments using
Form authentication, the default mode,
`GET /app/projects/Inception/users/{userId}/token` never
required `userId` to match the caller.
`TokenServletRequestWrapper` supplied the path value as
`skills_proxy_user`, and the OAuth layer loaded the target
user's authorities into the resulting JWT — including
`ROLE_SUPER_DUPER_USER` for a root administrator. The one
check that might have caught it, comparing
`proxyingSystemId` against the project id, is skipped on
`/root/**` routes because those URLs carry no project
identifier. A token for a known or discoverable root
username therefore meant complete system takeover: all
projects and user data, user and settings modification,
email to all users, persistent root grants.

Sources: NVD CVE-2026-92148
(https://nvd.nist.gov/vuln/detail/CVE-2026-92148);
GitHub advisory GHSA-gx26-q78q-6hxr
(https://github.com/NationalSecurityAgency/skills-service/security/advisories/GHSA-gx26-q78q-6hxr).

## Why it's DPoP-shaped

The other-user's-token family: an endpoint that hands out
a live credential for somebody else, replayable by
whoever asked. This series documented the stored variant
at dotCMS (#77, an API returning any user's live API-token
JWT) and Vendure (#88, session tokens in job data);
SkillTree's variant is issuance on demand — the token did
not need to be stored anywhere, because the server would
mint it for the asking. A sender-constrained token bound
to the target user's key makes the minted string inert in
the requester's hands: the endpoint can still be tricked
into issuing, but the issued credential only works for
the person it names.

The honest boundary: DPoP does not fix a missing
ownership check, and a deployment whose tokens are not
key-bound gains nothing until they are. The fix is the
one 4.6.1 ships — require the path `userId` to be the
caller, and do not let a proxy-identity parameter be
caller-controlled. Sender binding decides whether an
issuance bug like this is a takeover or a curiosity.

## Notes / honesty checks

- Gating: the attacker needs any authenticated account in
  a Form-authentication deployment and a known or
  discoverable root-administrator username. Insider
  escalation, not unauthenticated theft, and the entry
  does not claim otherwise.
- Distinguished from the issuance/authz items the series
  filters (MetaMCP CVE-2026-149102 and Archestra
  CVE-2026-149089 in this same window, where the attacker
  creates keys or obtains tokens under another client
  through authorization gaps): here the server issues a
  JWT that *is* the target user, root authorities
  included, through a token endpoint — the bearer-token
  class in its purest form.
- SkillTree is a Groovy/Java project; pydpop is a Python
  library with no role in fixing it. Upgrading to 4.6.1
  is the fix.
- No new issue or report was filed against SkillTree for
  this piece: the advisory is published and the patch is
  shipped.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
