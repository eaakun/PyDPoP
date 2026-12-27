# Ninety Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

Authorizer — the open-source, self-hostable authentication
and authorization server — accepted an attacker-controlled
`redirect_uri` on six authentication endpoints without
checking it against the configured `AllowedOrigins`
allowlist, and appended live tokens to wherever it pointed.
CVE-2026-146404 (HIGH 8.6, NVD published 2026-12-09,
GHSA-x3f4-v83f-7wp2, fixed in 2.0.1): the affected entry
points are ForgotPassword, MagicLinkLogin, Signup,
InviteMembers, the OAuth login handler, and VerifyEmail.
Password-reset, magic-link, email-verification, and
invitation tokens were delivered to attacker-chosen
destinations, and the email-verification path could
redirect with a full session — `access_token`, `id_token`,
and `refresh_token` — in the URL. An unauthenticated
attacker initiates a public flow naming their own server
as the destination; when the victim follows the legitimate
email link, the tokens land on the attacker's host, in
access logs, browser history, and referrer headers.

The detail that makes this an allowlist story rather than
a missing-feature story: the `/app` OAuth handler already
performed origin validation. The control existed in the
codebase; six sibling endpoints simply never called it,
even when an administrator had configured a restrictive
allowlist believing it covered the server.

Sources: NVD CVE-2026-146404
(https://nvd.nist.gov/vuln/detail/CVE-2026-146404);
GitHub advisory GHSA-x3f4-v83f-7wp2
(https://github.com/authorizerdev/authorizer/security/advisories/GHSA-x3f4-v83f-7wp2).

## Why it's DPoP-shaped

The token-misdelivery family, in its redirect form: the
server itself hands a live bearer credential to a
destination nobody validated, and whoever receives the
string owns the session. A sender-constrained access
token changes what the attacker's log file contains —
the redirect still leaks a string, but presenting it
requires the victim's proof key, which never travelled
through the email link. The refresh token is the sharper
case: it is the long-lived credential in the leaked set,
and binding refresh-token redemption to a client key is
exactly where sender constraint pays for itself longest.

The honest boundary: DPoP does not fix unvalidated
redirects, and it does nothing for the password-reset and
magic-link tokens in the same leak — those are
single-purpose email tokens, not OAuth access tokens, and
origin validation is their only fix. Sender binding
decides whether the session tokens in the URL are
credentials or souvenirs; the allowlist check decides
whether they are sent at all. Both, in that order of
urgency: upgrade to 2.0.1 first.

## Notes / honesty checks

- Gating: the attacker is unauthenticated but needs the
  victim to follow the legitimate email link
  (user interaction), and the deployment must use the
  affected email/OAuth flows. This is token theft via
  misdelivery, not an unauthenticated session mint.
- The sibling CVE-2026-35511 in the same window
  (OAuth callback linking an identity to an unverified
  pre-registered account by email match) was filtered:
  account-linking/issuance class, no victim token stolen
  or replayed.
- Authorizer is a Go project; pydpop is a Python library
  with no role in fixing it. Upgrading to 2.0.1 is the fix.
- No new issue or report was filed against Authorizer for
  this piece: the advisory is published and the patch is
  shipped.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
