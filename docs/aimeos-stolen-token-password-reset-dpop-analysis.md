# One Hundred Forty-Nine Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

Aimeos, CVE-2026-159156, published 2026-12-24
(HIGH 7.6): Aimeos 2023.04.1 before 2026.10.4
does not invalidate sessions or Sanctum tokens
when a password is changed or reset. An attacker
holding a stolen session cookie or Sanctum
token keeps access after the victim changes
their password — including, per the record,
indefinite admin access to the MCP server.
Fixed in 2026.10.4.

Sources: NVD record for CVE-2026-159156;
Aimeos release 2026.10.4
(https://github.com/aimeos/aimeos/releases/tag/2026.10.4).

## Why it's DPoP-shaped

Password reset is the recovery ceremony users
are told to perform when they suspect compromise.
Here it changed the password and left every
already-issued bearer string alive: session
cookies and Sanctum API tokens, indefinitely.
The victim does the right thing, the attacker
keeps the keys — and because Aimeos now exposes
an MCP server, a stolen token is not just shop
admin, it is a tool-calling identity an agent
can be pointed at.

Two controls address different halves. Revocation
on credential change is the direct fix, and it
is what 2026.10.4 adds. Sender-constraining
addresses the theft itself: a Sanctum-style API
token bound to a proof key cannot be replayed
from the attacker's machine after it leaks, so
the window between theft and reset stops being
total compromise. Long-lived, unbound,
unrevoked tokens are the worst combination this
series documents, and this CVE is all three.

The honest boundary: DPoP does not revoke
anything, and a token stolen together with its
proof key — from the same compromised host —
remains usable until expiry or revocation.
Session cookies are outside DPoP's scope
entirely. The patch is the fix; binding is what
makes the next stolen token a non-event. No
exploitation is reported in the sources checked.

## Notes / honesty checks

- Gating: attacker must first obtain a session
  cookie or Sanctum token; the flaw is that
  password change/reset does not cut it off.
- PHP project: analysis only, no library pitch.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
