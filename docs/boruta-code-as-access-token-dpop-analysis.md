# One Hundred Fourteen Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

boruta, an Elixir OAuth 2.0 / OpenID Connect server
library, disclosed 2026-12-16 (CVE-2026-147604, HIGH
7.6, GHSA-chcp-63fg-cmh2): an authorization code that
has not been exchanged yet was accepted as a bearer
access token. `Boruta.Oauth.Authorization.AccessToken.authorize/1`
authorized the request as the code's resource owner,
with the code's scopes — no access token was ever
issued, and neither the client secret nor the PKCE
code verifier was needed. The reverse also held: a
cached access token was accepted as an authorization
code at the token endpoint when the `redirect_uri`
matched.

The cause is a cache-key type confusion.
`Boruta.Ecto.TokenStore` caches authorization codes
and access tokens under the same key, built from the
token value alone. The database lookups filter on
token type; the cache-hit path did not check the type
at all, and `Token.ensure_valid/1` checks only
revocation and expiry. Affected: boruta from 1.0.0
before 2.3.9, and 3.0.0-beta.1 onward; boruta-server
using the default Ecto contexts is affected too,
including its admin API.

Sources: NVD CVE-2026-147604
(https://nvd.nist.gov/vuln/detail/CVE-2026-147604);
GitHub advisory GHSA-chcp-63fg-cmh2
(https://github.com/malach-it/boruta_auth/security/advisories/GHSA-chcp-63fg-cmh2).

## Why it's DPoP-shaped

The authorization-code flow's safety rests on one
sentence: a code alone is worthless. Codes travel in
the front channel — redirect URLs, browser history,
logs, `Referer` headers — and the design tolerates
that exposure because exchanging a code additionally
requires the client secret or the PKCE verifier. This
bug quietly deleted that guarantee for the code's
whole lifetime: anyone who saw the redirect URL could
present the code itself as a bearer <redacted> and
call protected resources with its scopes. It is the
token-type-confusion family (compare AVideo's public
page token accepted as control-plane auth, series
#109): the verifier checked that the string existed
and had not expired, but never what kind of credential
it was.

Sender-constraining is the second wall this design
was missing. A DPoP-bound access token carries a
`cnf` key thumbprint, and the resource server demands
a proof signed by that key; an authorization code has
no such binding, so a verifier enforcing
sender-constraining rejects it on structure, before
any lookup semantics get a chance to confuse types.
More generally, proof-of-possession collapses the
value of every front-channel artifact: codes, tokens,
and redirect URLs can leak, and the leaked strings
still cannot be presented by anyone but the key
holder.

The honest boundary: boruta is an Elixir library, and
the primary fix is the type check on the cache path
(or type-scoped cache keys) in 2.3.9 — DPoP does not
patch a lookup that returns the wrong credential
kind, and a deployment that never sender-constrains
its tokens gets no protection from this analysis. The
window is also short in practice: the legitimate
client usually exchanges the code within seconds,
though boruta-server's 600-second code TTL widens it
considerably.

## Notes / honesty checks

- Gating: the attacker must obtain an unexchanged
  code (front-channel exposure) and use it before
  exchange or `authorization_code_ttl` expiry.
- The reverse direction (access token as code) still
  needs client credentials and a matching
  `redirect_uri`, and PKCE blocks it; the advisory
  rates it lower impact.
- No exploitation is reported in the records checked.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
