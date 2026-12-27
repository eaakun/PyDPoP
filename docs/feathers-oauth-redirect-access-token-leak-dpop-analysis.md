# Eighty-Four Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

Feathers — the JavaScript real-time framework — let an
attacker turn a victim's OAuth login into a token delivery
to the attacker's own server, with two slashes.
`@feathersjs/authentication-oauth` 5.0.40 through 5.0.52
contained an open redirect in `OAuthStrategy.getRedirect`
that leaked the access token (CVE-2026-146579, MEDIUM 6.8,
published 2026-12-07).

After a user completes an OAuth login, Feathers redirects
them to the configured `oauth.redirect` URL, with the
freshly issued Feathers JWT access token appended to the
URL fragment (the dashboard URL, with the token after
`#access_token=`). When
`oauth.redirect` is a relative path, the `redirect` query
parameter can steer that destination. The validation in
`validateRedirectOrigin` used to skip the check entirely
for a relative base URL — a relative path was treated as
having no open-redirect risk — so a crafted redirect value
of `/evil.example` concatenated onto a base of `/` produces
the protocol-relative URL `//evil.example`, a different
host. The victim's browser navigates there, carrying the
access token in the URL, and the attacker's server logs it.
Account takeover follows from a single login the victim
chose to perform.

The fix commit (1f1e4b3b) closes the hole and documents the
shape in its own tests: relative redirects are now checked
against a placeholder origin that can never be a real host,
and a redirect must stay on the same origin as the
configured redirect or an allowed origin, or the flow fails
with `Invalid redirect path.` The tests pin the mechanism
exactly — `getRedirect({ accessToken: 'testing' },
{ redirect: '/evil.example/steal' })` must reject, while a
same-origin redirect returns the dashboard URL with the
token in the fragment — the token in the URL
is the vulnerability's payload, and the test suite now
asserts it cannot leave the origin. Fixed in 5.0.53.

Sources: NVD CVE-2026-146579
(https://nvd.nist.gov/vuln/detail/CVE-2026-146579); fix
commit
(https://github.com/feathersjs/feathers/commit/1f1e4b3b32aa19a6226a53ec47f8ebab92462c7f);
VulnCheck advisory
(https://www.vulncheck.com/advisories/feathers-feathersjs-authentication-oauth-5.0.40-before-5.0.53-open-redirect-leaking-oauth-token).

## Why it's DPoP-shaped

The stolen-session-credential replay family, ninth outing
— after Filestash #69 and Zoraxy #70, the two open-redirect
token captures this series has already documented. The
shape is the same: a redirect the attacker steers, a bearer
string riding in the URL, a server on the other end that
collects it. A sender-constrained token changes that deal:
the string is not sufficient without the holder's private
key, so a token harvested from a redirect URL fails
presentation. The honest boundary, as ever: DPoP does not
fix the open redirect. Validating the redirect origin —
which is what 5.0.53 does — is the fix. What DPoP changes
is whether the leaked string is worth anything afterwards.

What this one adds to the family is the smallness of the
hole. Filestash and Zoraxy needed an open redirect in a
server endpoint; Feathers needed two characters. The
vulnerable code was not a missing validation — it was a
validation with a deliberate carve-out: relative base URLs
were assumed safe, and `/` plus `/evil.example` is
`//evil.example`, which is not relative at all. The
framework's own docs now carry the warning in plain
language: with a relative redirect like `/`, use
`?redirect=dashboard` instead of `?redirect=/dashboard`,
since `//dashboard` points to a different host. The
attacker does not need to find a redirect the developer
left open; the developer's own configuration — a relative
redirect, the normal way to write one — is the redirect.

The proof-key-hands test passes cleanly here: the attacker
receives the bearer string and nothing else. A DPoP-bound
Feathers token would arrive at the attacker's server as a
string the attacker cannot present, because the proof key
never leaves the victim's browser. The token is the whole
credential — there is no refresh flow or second factor in
the fragment — so binding it closes the theft completely.

## Notes / honesty checks

- Gating, stated plainly: the attack requires a Feathers
  application whose `oauth.redirect` is a relative path
  (the common configuration), and a victim who follows a
  crafted link into the OAuth login. The attacker does not
  need an account on the application and does not need to
  defeat any authentication — the victim authenticates
  themselves, and the redirect does the rest.
- This entry is deliberately distinguished from the
  code-interception class the series filters (Umbraco
  #117553, ZITADEL #144969, and the SuperTokens Apple
  redirect trio CVE-2026-146634/35/36, filtered again in
  this same window): those capture an authorization code,
  which PKCE — not DPoP — is meant to protect. Feathers
  leaks the access token itself, in the redirect URL, and
  the token is replayed as a bearer string. That is the
  token class, and it is why this one is published and
  those are not.
- DPoP does not fix the open redirect, and Feathers does not
  issue DPoP-bound tokens today — the angle is the token
  class, not a claim about Feathers' roadmap. The fix is
  5.0.53, which pins redirects to the configured origin.
  The DPoP angle is the second line of defence: had the
  access token been sender-bound, the harvested string
  would have been unredeemable without the victim's proof
  key.
- The Feathers access token is the framework's own JWT
  session credential, not a third-party OAuth access token
  — the same session-credential boundary the series
  recorded for OpenAM #45049 and Open OnDemand #55171. The
  shape carries over (a bearer string the server accepts
  as identity); the protocol does not. pydpop issues
  DPoP-bound OAuth tokens; it does not issue Feathers
  tokens, and this piece claims nothing else.
- Feathers is a JavaScript project, not a Python one, and
  this is analysis, not a pitch: pydpop is a Python library
  and has no role in fixing Feathers. Upgrading to 5.0.53
  is the fix. What carries over is the control shape — a
  token bound to its holder's key survives the redirect
  that hands it to a stranger — and that is the only claim
  this piece makes about DPoP.
- No new issue or report was filed against Feathers for
  this piece: the CVE is published and the fix is shipped.
  This analysis does not disturb anyone.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
