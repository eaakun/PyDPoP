# One Hundred Fifty-Eight Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

OpenSign, CVE-2026-160093, published 2026-12-26
(CRITICAL 9.3): OpenSign before 3.3.1 left the
Parse class `defaultdata_Otp` without
authorization, so an unauthenticated attacker
holding the public Parse application ID could
write a chosen email login code for any account
through the Parse REST API, then call
`AuthLoginAsMail` to obtain the victim's session
token. A sibling flaw in the same window,
CVE-2026-160414 (CRITICAL 9.3, through 3.3.3),
let unauthenticated attackers log in as contacts
using the contact's email address as both
username and password.

Sources: NVD records for CVE-2026-160093 and
CVE-2026-160414; OpenSign fix commit
602c05caba444664b5978154afceadfbdca134a1.

## Why it's DPoP-shaped

A one-time code is only as strong as the channel
that proves it was sent to the account owner.
Here the code store itself was writable by anyone
with a public application ID, so the "proof of
email ownership" ceremony could be completed by
the attacker end to end — and the prize was a
session token, a bearer string that is the
victim's identity for as long as it lives. For an
e-signature platform, that identity can read,
download and modify signer documents.

The honest boundary: sender-constraining the
session token would not have stopped this,
because the attacker mints the session themselves
and would hold the binding key. The fix is the
patch — the OTP class must not be writable by
unauthenticated callers, and login codes must be
verified against server-side state the caller
cannot plant. Binding's place is downstream: a
session token copied out of a browser or a log
should not be replayable from another machine.
No exploitation is reported in the sources
checked.

## Notes / honesty checks

- Gating: unauthenticated, but the attacker needs
  the deployment's public Parse application ID
  and a target account email.
- Non-Python project: analysis only, no library
  pitch.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
