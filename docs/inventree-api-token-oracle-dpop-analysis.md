# One Hundred Sixty-Three Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

CVE-2026-161174, published 2026-12-28, HIGH 8.6
(CWE-639): InvenTree, the open-source inventory
management system, before 1.5.3 exposed a generic
metadata endpoint that let a caller select both
the target model and the `lookup_field`, passing
that field to Django REST Framework object lookup
before object-level authorization. A low-privileged
authenticated user could use distinguishable lookup
outcomes as an oracle over sensitive model fields —
including raw API token values for other users,
which could then be replayed with the token
owner's privileges, and password hashes. Fixed in
1.5.3 and 1.6.0.

Sources: NVD record for CVE-2026-161174;
InvenTree advisory GHSA-hv74-9q5w-p8v3; fix
commits 1c4cfd8a and 694d890c (PRs #12771 and
#12775); releases 1.5.3 and 1.6.0.

## Why it's DPoP-shaped

The oracle is the theft channel, but the reason
the theft matters is that the recovered value is a
bearer string: whoever presents another user's
raw API token is that user, from any machine, with
no further proof. A lookup-oracle bug in a system
of sender-constrained tokens would leak strings
that cannot be spent — the attacker would also
need each victim's private key, which no metadata
endpoint returns. Here, one authorization-ordering
mistake converted directly into impersonation of
any token holder, because the token alone was the
identity.

The honest boundary: DPoP does not fix the oracle.
Authorizing before lookup, and never letting a
caller name sensitive fields as lookup keys, is
the primary control, and the 1.5.3/1.6.0 patch is
that control; password hashes exposed by the same
mechanism are unaffected by token binding and
should be treated as compromised. Sender-constraining
changes only the economics of the recovered API
tokens — and only for tokens actually issued as
bound; a deployment that keeps issuing plain
bearer API tokens keeps the replay property this
incident exploited. No exploitation is reported in
the sources checked.

## Notes / honesty checks

- Gating: a low-privileged authenticated account
  is required; the endpoint is not unauthenticated.
- Treat other users' API tokens and password
  hashes as exposed on affected deployments:
  rotate tokens, force password resets where hashes
  may have been read.
- Analysis only, no library pitch.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
