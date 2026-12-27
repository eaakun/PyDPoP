# One Hundred Fifty-Seven Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

Bravura Security Fabric, CVE-2026-145749 and
CVE-2026-145748, published 2026-12-26 (HIGH 7.2
and 7.4): in 12.9 before 12.9.1 build 42857 and
12.10 before 12.10.1 build 43125, the identity
service's cookie sign-out endpoint built its
token-revocation URL from the request's Host
header. An unauthenticated remote attacker could
make the server send requests — including an
access token — to an arbitrary host and port, and
sign-out might not revoke the token at all. The
sibling flaw: signing out of the previous
interface did not invalidate the background
identity session, so an obtained session cookie
kept working, including as a REST API bearer
token, after the user signed out.

Sources: NVD records for CVE-2026-145749 and
CVE-2026-145748; Bravura advisory
(https://www.bravurasecurity.com/cve-2026-145749-and-cve-2026-145748-sign-out).

## Why it's DPoP-shaped

This is token misdelivery by the token's own
custodian: the one request whose entire job is to
kill a token instead mailed it to an
attacker-chosen address, because the destination
came from an untrusted header. And the token
being mailed was a bearer string — the receiving
host needs nothing else to present it. The sibling
flaw completes the picture: even a user who did
sign out left a session that still answered as a
bearer token, so revocation was theatre on both
paths.

The honest boundary: sender-constraining the
access token would have changed the first flaw's
outcome — a token delivered to the wrong host
that only its holder's key can present is a dead
string in the attacker's log. It would not fix
the revocation endpoint building URLs from Host
headers, nor sessions that survive sign-out; those
need the patch, and revocation that actually
revokes remains the primary control. No
exploitation is reported in the sources checked.

## Notes / honesty checks

- Gating: the Host-header flaw is unauthenticated
  and remote; the session-survival flaw needs an
  already-obtained session cookie.
- Non-Python enterprise identity product:
  analysis only, no library pitch.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
