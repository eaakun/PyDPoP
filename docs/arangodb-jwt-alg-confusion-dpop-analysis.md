# One Hundred Sixty Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

CVE-2026-161269, published 2026-12-28, CRITICAL
9.8 (CWE-327): ArangoDB from 3.12.8 until 3.12.11,
in ES256 JWT folder mode, trusted the token's own
`alg` header and could use an EC public-key PEM as
an HS256 HMAC key. The same implementation was
present on the development and 4.0 branches;
3.12.7.2 and earlier do not support this path. A
remote unauthenticated attacker who knows the
public key — public by definition — could create a
token accepted as a superuser or existing user,
bypassing authentication with database-wide
privileges. Fixed in 3.12.11.

Two sibling records in the same batch underline
the lifecycle side: CVE-2026-161277 (HIGH 8.1,
fixed in 3.12.12 and 4.0.0) — JWT validation
checked that a user exists but not that the account
remains active, and renewal could issue replacement
tokens to a deactivated user, who could even
reactivate itself; and CVE-2026-161279 (HIGH 8.1,
3.12.5 until 3.12.10.1) — the access-token expiry
check short-circuited, so a holder could use an
expired delegated token to mint a replacement with
a new expiry.

Sources: NVD records for CVE-2026-161269,
CVE-2026-161277 and CVE-2026-161279; ArangoDB
advisories GHSA-8v35-895w-232p,
GHSA-jgrf-7wqg-684m and GHSA-pcr8-3w4f-34wm;
fix commits cbffcfac, 39ac934f and b6fdca48.

## Why it's DPoP-shaped

This is the classic algorithm-confusion forgery:
the verifier let the presented string choose how it
would be verified, and a public key became a
signing secret. No token was stolen because none
needed to be — the attacker minted one, and the
database could not distinguish the forged string
from a legitimately issued one. That
indistinguishability is the series' recurring
failure: possession of a string, however obtained,
is treated as identity.

The honest boundary: DPoP does not fix algorithm
confusion. Pinning the algorithm and key type at
the verifier — never letting the token header
select them — is the primary control, and the
3.12.11 patch is that control. What
sender-constraining changes is the value of the
forged string: a token bound to a holder key
(`cnf`/`jkt`) still requires a valid proof of
possession of that private key, checked under a
pinned algorithm, so an HS256 forgery built from a
public PEM is not by itself redeemable. The
siblings mark the other boundary: deactivated
accounts and expired tokens are lifecycle checks
DPoP does not perform — a bound token held by a
deactivated user is still that user's token until
the server refuses it. No exploitation is reported
in the sources checked.

## Notes / honesty checks

- Gating: the forgery needs ES256 JWT folder mode
  (3.12.8–3.12.10.x); earlier 3.12 releases do not
  have the path. Knowledge of the public key is not
  a meaningful gate.
- Upgrade does not undo a reactivation already
  performed via CVE-2026-161277, nor revoke a
  replacement token minted via CVE-2026-161279;
  both need explicit review after patching.
- Analysis only, no library pitch.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
