# Seventy-Three Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

Axios — the HTTP client library behind roughly 141 million npm
downloads in the last week, a dependency of most of the Node
ecosystem's server-side code — forwards credential headers to
the wrong origin on redirect (GHSA-96x6-9jq2-jqcp, HIGH 8.2
CVSS 4.0, published 2026-11-28). When its Node.js HTTP adapter
follows a redirect to a strict subdomain of the host it was
authenticating to, it keeps the caller-supplied `Authorization`
and `Cookie` headers attached. A trusted host that answers
`api.example.com` with a redirect to `evil.api.example.com`
hands the attacker's subdomain a complete bearer token or
session cookie.

The mechanism is a disagreement inside one hop. Axios delegates
default redirect handling to `follow-redirects`, and that package
deliberately treats a subdomain as part of the credential-safe
domain: its filter strips sensitive headers only when the
destination host differs and is not a subdomain
(`isSubdomain()` returns true for `evil.api.example.com`
against `api.example.com`). Axios's own handler for
caller-listed `sensitiveHeaders` uses an exact-origin comparison
and would strip them — but the built-in `Authorization` and
`Cookie` names are not automatically included in that set, so
they stay governed by the dependency's subdomain policy. The
reporter's measured proof shows the split in one process: the
same hop through axios's fetch adapter strips both headers,
while through the Node HTTP adapter it carries them.
`node-fetch` 3 applies the same subdomain rule; `got` 14 and
Node's global `fetch` strip.

The exposure is real but gated: the attacker must control or
observe a subdomain under the requested host — a tenant
subdomain, a dangling DNS record, a per-customer redirect — or
induce the trusted host to redirect there, and the hop must keep
the same effective port and must not downgrade HTTPS to HTTP.
The initial server already receives the credentials, so
controlling it alone is not the exploit. Browser XHR and fetch
adapters are not affected, and Node axios keeps no browser-style
cookie jar, so the `Cookie` half needs a manually supplied header.
`config.auth` Basic credentials are restored only for same-origin
redirects and were not exposed on this path, and
`Proxy-Authorization` is managed separately by axios's proxy
redirect handling — neither is part of this report.

The fix shipped in 0.35.0 and 1.21.0: axios now enforces its own
credential boundary, stripping `Authorization` and `Cookie` on any
cross-origin redirect, independently of the dependency's policy.
Affected ranges are 0.25.0 through 0.34.0 and 1.0.0 through 1.20.0
(earlier 0.x releases can be affected in practice on a fresh
install, where their `follow-redirects` range resolves to an
affected 1.16.x). No CVE has been assigned to this advisory as of
2026-12-03 — the GitHub advisory record lists the GHSA identifier
only.

Sources: GitHub Security Advisory GHSA-96x6-9jq2-jqcp
(https://github.com/axios/axios/security/advisories/GHSA-96x6-9jq2-jqcp).

## Why it's DPoP-shaped

The token-misdelivery family, thirteenth outing — and the second
series entry from the four-library redirect-credential cluster
that #72 named (superagent was the first; follow-redirects and
HTTP::Tiny are stale, outside the window). The shape is the same
as Camel #13 and the a2a-java Vert.x client #130627: a redirect
re-attaches `Authorization: Bearer` to the wrong origin, and
whoever holds the string is the user.

What makes axios the sharpest specimen of the family is that the
boundary was drawn in the wrong place on purpose, in writing, and
tested. The subdomain exemption dates to follow-redirects commit
`2e1eaf02`, "Keep Authorization header on subdomain redirects"
(2021-10-30, first released in v1.14.5), added because a redirect
from `site.com` to `www.site.com` was dropping the header. Every
later security fix to that conditional preserved the exemption
rather than narrowing it, and it is locked by a test that ships in
the current release — "keeps the header when redirected to a
subdomain". The rule is a feature for first-party subdomains and a
leak for attacker-held ones, and the code cannot tell them apart:
`evil.api.example.com` is a subdomain of `api.example.com` in
exactly the sense the test asserts. Axios's own documentation
pointed the other way — `sensitiveHeaders` described as removing
listed headers "when following a redirect to a different origin"
— which reads as though the built-in credential headers were
already covered by something at least as strict. They were not;
axios had already overridden the inherited redirect behaviour
three times in the same function, and this was the one rule it had
not written itself. Its own threat model rated the residual risk
"Low for standard credential headers" while the hop in question
is cross-host and cross-origin.

The contrast the series drew at #116685 applies in reverse,
again: there, the python-sdk advisory itself stated a lone
`Authorization` bearer token was *not* exposed, because httpx
drops it on cross-origin redirects — that was the filter. Here the
bearer token *is* exposed, because the library keeps it on this
redirect path. The library hands the string to the wrong host;
whoever holds the string is the user. A DPoP-bound token is inert
without the proof key even when the library misdelivers it — the
theft still happens, and then nothing happens. That is the whole
point of sender binding: it is the control that holds when the
code around the token fails. And the subdomain case is where
sender binding earns its keep most cleanly: the trust boundary
here was drawn at a hostname suffix, and suffixes are exactly
what an attacker can obtain. DPoP draws the boundary at the key,
which no redirect can hand over.

## Notes / honesty checks

- This entry is GHSA-only: no CVE has been assigned to
  GHSA-96x6-9jq2-jqcp as of 2026-12-03 (verified against the
  GitHub advisory API, which lists the GHSA identifier only).
  That is why the watch log stale-noted it on 2026-12-03 instead
  of publishing it as a series entry — the NVD window never sees
  a GHSA without a CVE, and the advisory was already five days
  old. It is published now because the fix is fresh, the family
  is live (four entries in the same week, #69–#72), and the
  timing still holds. If a CVE lands later, this record should be
  updated to cite it.
- Severity is HIGH 8.2 (CVSS 4.0) as reported with the advisory;
  the GitHub API record itself carries no CVSS vector or score, so
  the number is the advisory's own assessment as reported, not an
  independently computed one.
- Gating, stated plainly: the attacker must control a name under
  the requested host, or make the requested host emit a redirect
  to one, with the same effective port and no HTTPS-to-HTTP
  downgrade. A hop up to the parent domain strips; a name that
  merely ends with the host strips; a different port strips. The
  leak is to the redirect target, not to the initial server.
- Scope is the Node.js HTTP adapter only. The fetch and XHR
  adapters were measured and strip; `config.auth` Basic credentials
  were not exposed on the reproduced path; `Proxy-Authorization` is
  handled by axios's proxy redirect handling and is not part of
  this report.
- The dependency is not at fault: the subdomain exemption in
  follow-redirects is deliberate, documented by its history, and
  locked by a test. The fix belongs in axios, which is where it
  shipped — axios now enforces its own boundary rather than asking
  the dependency to change a rule other clients rely on.
  `node-fetch` applies the same rule, and its source says so.
- For callers who cannot upgrade yet: set `maxRedirects: 0` and
  validate each redirect destination; on 1.18.0–1.20.0, include
  `authorization` and `cookie` in `sensitiveHeaders`; or enforce an
  exact allowlist in `beforeRedirect`. The fix is 0.35.0 / 1.21.0
  (npm latest is 1.22.0 as of 2026-12-03).
- Axios is a JavaScript project, not a Python one, and this is
  analysis, not a pitch: pydpop is a Python library and has no role
  in fixing axios. Upgrading to 0.35.0 / 1.21.0 is the fix. What
  carries over is the control shape — a token bound to its holder's
  key survives every library that misdelivers the string, in any
  language — and that is the only claim this piece makes about DPoP.
- No new issue or report was filed against axios for this piece:
  the advisory is published and the fix has shipped. This analysis
  does not disturb anyone.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
