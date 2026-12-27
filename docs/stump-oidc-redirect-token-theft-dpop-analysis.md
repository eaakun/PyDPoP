# One Hundred Seventeen Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

Stump (before 0.1.15), disclosed 2026-12-17
(CVE-2026-155354, HIGH 8.6, GHSA-5j22-3mrq-ffx4):
when OIDC login was enabled, the
`/api/v2/auth/oidc/authorize` endpoint accepted
`redirect_uri` and `generate_token` from the query
string and carried them in a client-controlled state
value without strict validation.

An unauthenticated attacker sends a victim a crafted
Stump login link with `generate_token` enabled and
`redirect_uri` pointing at an attacker site. The
victim signs in through their identity provider
exactly as normal — and lands on the attacker's page
with their access *and refresh* tokens in the URL.
The refresh token is the worse half: it converts a
one-click mistake into durable impersonation until
expiry or revocation. Fixed in 0.1.15.

Sources: NVD CVE-2026-155354
(https://nvd.nist.gov/vuln/detail/CVE-2026-155354);
GitHub advisory GHSA-5j22-3mrq-ffx4
(https://github.com/stumpapp/stump/security/advisories/GHSA-5j22-3mrq-ffx4).

## Why it's DPoP-shaped

Same family as the Waline case disclosed the same
day, with the stakes raised: here the misdelivered
strings include the long-lived credential. OAuth's
own defenses assume the redirect target is validated
against a registered allowlist; when an application
instead trusts a caller-supplied `redirect_uri`
carried in client-controlled state, the whole flow
becomes a token-mailing service that authenticates
the victim first, for credibility.

Sender-constraining changes what the attacker
receives. Access and refresh tokens bound to the
holder's proof-of-possession key — RFC 9449 DPoP for
the access token, and the same binding principle
applied at refresh — would be inert in the
attacker's URL logs: redemption requires the private
key that never left the legitimate client. The
redirect validation still has to be fixed, but the
failure mode drops from "durable impersonation" to
"a wasted click".

The honest boundary: Stump is a Rust media server,
not a Python OAuth deployment, and its OIDC-issued
tokens are not DPoP-bound today — nothing here is
retrofitted by a DPoP library. The fix that matters
is upgrading to 0.1.15. The lesson generalizes to
every "login link" feature: if the destination of a
freshly minted token is caller-controlled, the
token's lifetime and scope are the attacker's to
spend.

## Notes / honesty checks

- Gating: OIDC must be enabled, and the victim must
  open the crafted link and complete sign-in.
- No exploitation is reported in the records checked.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
