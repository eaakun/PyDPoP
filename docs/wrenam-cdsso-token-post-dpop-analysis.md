# One Hundred Eighteen Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

Wren:AM (through 15.3.1), disclosed 2026-12-17
(CVE-2026-146980, HIGH 8.8, GHSA-gjr2-ph6j-4q4h):
the `/cdcservlet` endpoint implements cross-domain
SSO (CDSSO) for policy agents. For a user with a
session, it returns a page that automatically posts
an authentication response containing the user's SSO
token ID to the `goto` URL of the request.

With unique SSO token cookies disabled — the
default — the server never checked that the `goto`
URL belongs to a registered agent. An unauthenticated
attacker who gets a user to open a crafted link
receives that user's SSO token ID and takes over the
session, an administrator's included; no account,
agent profile, or configuration change is needed.
With unique cookies enabled the check existed but
could be bypassed with URLs that server and browser
parse differently (a backslash or userinfo in the
authority), though the token sent in that mode is
restricted to the agent. The flaw was inherited from
OpenAM and corresponds to ForgeRock Security
Advisory 201901-06 — a known shape, re-found in the
successor codebase. The fix sends the response only
to an absolute http(s) URL matching the scheme, host,
and port of a root URL of the requesting agent;
blocking `/cdcservlet` at a reverse proxy is the
workaround where CDSSO is unused.

Sources: NVD CVE-2026-146980
(https://nvd.nist.gov/vuln/detail/CVE-2026-146980);
GitHub advisory GHSA-gjr2-ph6j-4q4h
(https://github.com/WrenSecurity/wrenam/security/advisories/GHSA-gjr2-ph6j-4q4h).

## Why it's DPoP-shaped

Third token-misdelivery disclosure of the same day,
and the oldest design: a bearer session credential
posted to a caller-named destination. The SSO token
ID is a string; whoever receives the POST owns the
session. The `goto` parameter was trusted because
CDSSO's whole job is handing the session to another
domain — the feature and the vulnerability are the
same mechanism, separated only by whether the
destination was verified.

Sender-constraining is the control that survives a
destination mistake. A session credential bound to
the holder's key or channel — the proof-of-possession
pattern DPoP standardizes for OAuth access tokens —
would be inert when posted to the wrong origin:
replaying it requires proof only the legitimate
holder can produce. Destination validation remains
the primary fix, but binding converts its failure
from session takeover into a useless string in an
attacker's log.

The honest boundary: an SSO token ID in a Java IAM
platform is not an OAuth access token, and no DPoP
library retrofits Wren:AM. The fix that matters is
the patched release and registering every CDSSO host
in the agent's root URLs before upgrading. The
general lesson is the one this series keeps meeting:
handing a bearer string to a named destination is
safe only as long as the naming is verified — bind
the token to its holder and the verification stops
being load-bearing.

## Notes / honesty checks

- Gating: the victim must hold a session and open
  the crafted link; the default cookie mode needs no
  other precondition.
- No exploitation is reported in the records checked.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
