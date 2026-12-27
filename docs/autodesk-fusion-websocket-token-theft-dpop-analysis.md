# Eighty-Seven Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

A malicious webpage could reach into a running copy of
Autodesk Fusion on the victim's machine and take its
authentication tokens. CVE-2026-144308 (HIGH 8.0,
published 2026-12-08) is an information-exposure flaw in
Fusion's local WebSocket service: visiting a crafted page
while Fusion is running lets the page obtain authentication
tokens, access sensitive information, or perform
unauthorized file operations in the current user's context.

Autodesk's advisory ADSK-SA-2026-0027 (originally
published 2026-12-01, revised 2026-12-08) covers five
Fusion vulnerabilities; three of them end at the token.
CVE-2026-144222 (HIGH 8.1): a crafted script or add-in
executed in Fusion can obtain a valid authentication token
and establish an authenticated web session as the user.
CVE-2026-144223 (HIGH 8.6): an unauthenticated local
process accessing the embedded WebView debugging interface
can execute JavaScript in the WebView, read local files,
or obtain the user's authentication tokens. Affected:
Fusion 2706.1.14 and earlier; mitigated in 2707.1.23 and
newer.

The webpage variant is the one that needs no foothold at
all — no local process, no add-in, just a browser tab and
a running desktop application whose local service answers
callers it should not.

Sources: NVD CVE-2026-144308, CVE-2026-144222,
CVE-2026-144223 (https://nvd.nist.gov/vuln/detail/CVE-2026-144308,
https://nvd.nist.gov/vuln/detail/CVE-2026-144222,
https://nvd.nist.gov/vuln/detail/CVE-2026-144223);
Autodesk advisory ADSK-SA-2026-0027
(https://www.autodesk.com/trust/security-advisories/adsk-sa-2026-0027).

## Why it's DPoP-shaped

The stolen-session-credential replay family, eleventh
outing — the cross-site local-service shape this series
met at #14, where a malicious page used Google Cloud
Shell's WebSocket to exfiltrate an OAuth access token
(CVE-2026-85267). The mechanism differs; the economics
are identical. A token that a webpage can extract is a
string, and a string can be presented from anywhere. A
sender-constrained token changes what extraction buys:
the harvested string fails presentation without the
holder's private key, which never transits the local
WebSocket service. The theft still happens; it just stops
being an identity.

The honest boundary: DPoP does not fix a local service
that answers unauthenticated callers, and it does not
protect the file operations or sensitive information the
same flaw exposes. Origin validation and authentication
on the local service — the 2707.1.23 fix — is the repair.
Sender binding is the second line: it decides whether the
token portion of the haul is worth anything afterwards.

## Notes / honesty checks

- Gating: Fusion must be running (webpage variant), the
  victim must visit the crafted page, and exploitation
  requires user interaction per the vendor advisory. The
  add-in and local-process variants require code already
  executing on the machine, which is a weaker claim; this
  entry rests on the webpage variant.
- The advisory does not specify the token type or whether
  the extracted tokens are accepted from other machines;
  the DPoP angle is conditional on the tokens being
  bearer-presentable, which "obtain authentication tokens"
  plus CVE-2026-144222's "establish an authenticated web
  session" strongly suggests but does not prove. Stated
  plainly rather than assumed.
- Autodesk is not a Python project and pydpop has no role
  in fixing Fusion; upgrading to 2707.1.23 is the fix.
  This is analysis of the control shape, not a pitch.
- No new issue or report was filed against Autodesk for
  this piece: the advisory is published and the fix is
  shipped.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
