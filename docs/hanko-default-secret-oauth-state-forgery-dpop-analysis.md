# One Hundred Four Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

Hanko — the open-source passkey/authentication server —
shipped a hard-coded default secret, and the default was
load-bearing. CVE-2026-150644 (HIGH 8.6, NVD published
2026-12-12; GHSA-f69f-xmgp-jr7p, published 2026-12-11,
rated critical by the advisory; fixed in backend 3.2.2):
deployments that never set `secret_keys` silently ran on
a publicly known default string — still carrying the
maintainer's own `// TODO: should we really set this?`
comment. That key encrypts the third-party OAuth state,
so an unauthenticated attacker could forge a perfectly
valid state with an attacker-chosen `redirect_to` and
`code_verifier`, have the victim's one-time `hanko_token`
redirected to the attacker's URL (the redirect allowlist
is checked at flow initiation, never at the callback),
and redeem it — the PKCE verifier check passes because
the attacker chose the verifier — for a full session as
the victim. The advisory reports end-to-end verification
against a source-built instance; the same default key
also encrypts SAML state and serves as the KEK for the
local JWK store.

Sources: NVD CVE-2026-150644
(https://nvd.nist.gov/vuln/detail/CVE-2026-150644);
GitHub advisory GHSA-f69f-xmgp-jr7p
(https://github.com/teamhanko/hanko/security/advisories/GHSA-f69f-xmgp-jr7p).

## Why it's DPoP-shaped

Two families stacked: the default-key forgery family
(ONLYOFFICE #79, Komodo #80, WuKongIM #78) supplied the
state, and the token-capture-and-redeem family supplied
the ending — a one-time bearer token mailed to an
unchecked destination and presented by whoever caught it.
A sender-bound token breaks the second half: the
exfiltrated `hanko_token` would be inert in the
attacker's hands, because redemption would require the
holder's proof key, which was never in the redirect. It
does not break the first half — a public default key
encrypting login state is broken regardless of what the
token looks like.

The honest boundary: Hanko is a Go project; pydpop is a
Python library with no role in fixing it. The fix is
3.2.2 plus actually configuring `secret_keys` — and
treating any deployment that ran on the default as
compromised, since the same key protected SAML state
and the at-rest JWK store.

## Notes / honesty checks

- Gating: only deployments that never configured
  `secret_keys` are affected; the victim must complete a
  third-party (GitHub/Google/custom) sign-in through the
  forged flow — zero interaction if they already hold an
  active IdP session, per the advisory.
- Severity disagreement, stated plainly: NVD scores
  8.6 HIGH; the GitHub advisory rates it critical.
- No new issue or report was filed against Hanko for
  this piece: the advisory is published and the patch
  is shipped.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
