# Ninety-Two Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

@platformatic/mcp — the Model Context Protocol server
framework from the Platformatic project — let an
unauthenticated attacker steal a victim's OAuth access
token through an unvalidated `redirect_uri` in its OAuth
routes. CVE-2026-149207 (HIGH 7.5, NVD published
2026-12-10, GHSA-2895-p8wj-5w38, fixed in 2.5.3):
a crafted `/oauth/authorize` link carries an
attacker-controlled `redirect_uri`, and the
`/oauth/callback` handler appends the `access_token` to
that URL — the victim's browser is sent to the attacker's
host with a live token in tow, and the attacker replays
it for victim impersonation. Affects versions 1.1.0
through before 2.5.3.

The shape is the one this series keeps meeting: the
server itself delivers the credential to a destination
nobody validated. The MCP angle sharpens it — this is
not a stray web app, it is the authorization flow of a
framework that wires AI clients to tools, where the
token is the whole trust relationship between the user
and the server.

Sources: NVD CVE-2026-149207
(https://nvd.nist.gov/vuln/detail/CVE-2026-149207);
GitHub advisory GHSA-2895-p8wj-5w38
(https://github.com/platformatic/mcp/security/advisories/GHSA-2895-p8wj-5w38).

## Why it's DPoP-shaped

The token-misdelivery family, in its redirect form, and
its nineteenth outing — the direct sibling of
Authorizer #90, published the same week: an
`redirect_uri` nobody checked, a live access token
appended to the attacker's URL. A sender-constrained
access token changes what the attacker's server log
contains — the callback still leaks a string, but
presenting it requires the victim's proof key, which
never travelled through the authorization link. The
theft becomes a souvenir instead of a session.

The honest boundary: DPoP does not fix unvalidated
redirects, and it does nothing for the authorization
code in the same flow — that is PKCE's job. The fix is
the one 2.5.3 ships: validate the redirect destination
against the registered set. Sender binding decides
whether a redirect bug is a leak or a takeover; the
allowlist decides whether the token is sent at all.

## Notes / honesty checks

- Gating: the attacker is unauthenticated but needs the
  victim to follow the crafted authorization link (user
  interaction). This is token theft via misdelivery, not
  an unauthenticated session mint.
- Retrospective CVE publication: the advisory was
  published 2026-10-07 and the 2.5.3 fix released
  2026-10-05; the CVE record only published 2026-12-10.
  Only pre-2.5.3 deployments are still exposed, on the
  same pattern as ng-antd-admin #26.
- @platformatic/mcp is a TypeScript project; pydpop is a
  Python library with no role in fixing it. Upgrading to
  2.5.3 is the fix.
- No new issue or report was filed against
  platformatic/mcp for this piece: the advisory is
  published and the patch is shipped.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
