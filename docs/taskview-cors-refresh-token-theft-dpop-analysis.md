# Ninety-Five Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

Taskview Community — a self-hosted project and task
management platform — accepted the `null` origin with
credentials in its CORS middleware, so an attacker
could read a victim's refresh-token responses
cross-origin. CVE-2026-149212 (HIGH, NVD published
2026-12-10, GHSA-p7h5-m7pj-2vq3, fixed in 1.57.0): the
attacker hosts a page with a sandboxed iframe that
sends credentialed requests to
`POST /module/auth/refresh/token`, and the browser
hands the response back — a visiting victim's access
and refresh tokens, readable by the attacker's page,
and the account with them. The chain has three links
and all three were in place: the CORS middleware
whitelisted `null` with credentials, the session cookie
was `SameSite=None`, and the refresh endpoint returned
fresh tokens to whoever asked with the victim's
cookies.

The theft needs no vulnerability in the victim's
browser and no break-in on the server — just a page
visit. The refresh token is the prize: it is the
credential that mints new access tokens indefinitely,
and it was served to a cross-origin reader like any
other JSON.

Sources: NVD CVE-2026-149212
(https://nvd.nist.gov/vuln/detail/CVE-2026-149212);
GitHub advisory GHSA-p7h5-m7pj-2vq3
(https://github.com/Gimanh/taskview-community/security/advisories/GHSA-p7h5-m7pj-2vq3).

## Why it's DPoP-shaped

The stolen-bearer family, in its CORS form — closest
kin to mcp-remote #6, req_llm #18, and Thunderbird
#33, where the token crossed a boundary it should
never have crossed, and to Hermes #68, where the
origin boundary was the whole vulnerability. A
sender-constrained access token is inert in the
attacker's iframe: the response still leaks a string,
but presenting it requires the victim's proof key,
which lives in the victim origin's storage and never
crosses to the `null`-origin page. The refresh token
is the sharper case: binding refresh-token redemption
to the same client key (`dpop_jkt`) makes the stolen
refresh token equally inert — the long-lived credential
dies with the theft instead of outliving it.

The honest boundary: DPoP does not fix a permissive
CORS policy, and it does nothing for the session
cookie that authorized the refresh call in the first
place. The fix is the one 1.57.0 ships: reject the
`null` origin with credentials and stop serving tokens
to cross-origin readers. Sender binding decides
whether a CORS bug is a leak or a takeover; the
origin check decides whether the tokens are served at
all.

## Notes / honesty checks

- Gating: the attacker needs a logged-in victim to
  visit the attacker's page (user interaction), and
  the deployment must run the affected CORS
  configuration. This is token theft via misdelivery,
  not an unauthenticated session mint.
- Retrospective CVE publication: the fix commit landed
  2026-10-04 and the advisory published 2026-11-14;
  the CVE record only published 2026-12-10. Only
  pre-1.57.0 deployments are still exposed, on the
  same pattern as platformatic/mcp #92.
- Taskview is a TypeScript project; pydpop is a Python
  library with no role in fixing it. Upgrading to
  1.57.0 is the fix.
- No new issue or report was filed against Taskview for
  this piece: the advisory is published and the patch
  is shipped.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
