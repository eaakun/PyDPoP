# One Hundred Fifteen Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

Mendix Forgot Password module (Siemens), disclosed
2026-12-16 (CVE-2026-152677, CVSS v4.0 8.6, Siemens
advisory SSA-282898): the module lets users reset
their password and then signs them in automatically.
For that auto-sign-in it creates a short-lived
sign-in token and stores it in the application's
database. In versions >= V6.4.0 and < V6.6.0, the
module's access rules allowed anyone who is not
logged in to read that stored token.

The token is valid for about five seconds, but that
is enough: an attacker who keeps requesting the
stored tokens can obtain one while a user is
finishing a password reset, and use it to sign in as
that user — an unauthenticated remote account
hijack. Fixed in V6.6.0; Siemens' mitigation for
unpatched deployments is to remove read access to
`AuthResetTemp.UUID` for the guest module roles, or
constrain it so guests cannot read other users'
records.

Sources: NVD CVE-2026-152677
(https://nvd.nist.gov/vuln/detail/CVE-2026-152677);
Siemens SSA-282898
(https://cert-portal.siemens.com/productcert/html/ssa-282898.html).

## Why it's DPoP-shaped

This is the token-theft family in its disclosure
form: a bearer credential whose entire security is
"nobody else can read the string", stored where
unauthenticated callers could read it. The five-second
lifetime looks like a control, but it only sets the
polling rate — the attacker does not need to guess
the token or win a race against expiry, just to keep
asking until a victim's reset puts a live one in the
table. Short TTLs shrink the window; they do not
change who can present the token inside it.

Sender-constraining is the control that changes that
second half. A sign-in token bound to the browser
session or key that initiated the reset — the
proof-of-possession pattern DPoP standardizes for
OAuth access tokens — would be inert in the
attacker's hands even when read in time: presenting
it would require the holder's private key, which
never touched the database row. The disclosure would
remain a bug to patch, but it would stop being an
account hijack.

The honest boundary: this token is not an OAuth
access token, and Mendix is a low-code platform, not
a Python stack — nothing here is retrofitted by a
DPoP library. The fix that matters is the upgrade to
V6.6.0 and the access-rule correction; the general
lesson is that any "read the row, become the user"
token needs either strict read authorization or a
holder binding, and preferably both.

## Notes / honesty checks

- Gating: a victim must be completing a password
  reset while the attacker polls; the advisory's
  CVSS vector reflects the user interaction required.
- No exploitation is reported in the records checked.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
