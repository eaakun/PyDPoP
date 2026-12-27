# Seventy-Two Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

Superagent — the Node.js HTTP client library (16,643 stars),
a dependency of half the Node ecosystem's test suites and
tooling — forwards credential headers to the wrong origin on
redirect (CVE-2026-142211, MEDIUM 5.9, published
2026-12-02). `Request.prototype._redirect` forwards
`Authorization`, `Cookie`, and `Proxy-Authorization` headers
to a different origin on redirect; an attacker-controlled
server in a redirect chain can return a 305 or other redirect
to its own host and capture bearer tokens, basic-auth
credentials, session cookies, or proxy credentials. No fixed
version is named in the NVD record, and none has shipped:
the latest npm release is still 10.4.2, and the underlying
report — issue #1869, "Proxy-Authorization is forwarded to a
different origin on redirect" — has been open since
2026-11-07.

Sources: VulnCheck advisory
(https://www.vulncheck.com/advisories/superagent-through-10.4.2-credential-leak-via-cross-origin-redirect-headers);
NVD CVE-2026-142211; reporter issue
(https://github.com/forwardemail/superagent/issues/1869).

## Why it's DPoP-shaped

The token-misdelivery family, twelfth outing — and the
textbook case. Camel #13 was the same shape (a redirect
re-attaches `Authorization: Bearer` to the wrong origin),
and the a2a-java Vert.x client #130627 was the same shape
again. The contrast the series drew at #116685 also applies
in reverse: there, the python-sdk advisory itself stated a
lone `Authorization` bearer token was *not* exposed, because
httpx drops it on cross-origin redirects — that was the
filter. Here the bearer token *is* exposed, because
superagent does not drop it on these redirect paths. The
library hands the string to the wrong host; whoever holds
the string is the user. A DPoP-bound token is inert without
the proof key even when the library misdelivers it — the
theft still happens, and then nothing happens. That is the
whole point of sender binding: it is the control that holds
when the code around the token fails.

## Notes / honesty checks

- Severity is MEDIUM 5.9, and the reporter's own scoping
  is narrower than the NVD record: issue #1869 found that
  on ordinary cross-origin redirects superagent *does*
  strip `Authorization` and `Cookie` and keeps only
  `Proxy-Authorization` (self-assessed CVSS 3.1). The
  NVD/VulnCheck record covers `Authorization` and `Cookie`
  as well, via 305 and other redirect paths. The honest
  statement is the NVD record's; the narrower everyday case
  is the reporter's. Either way, a credential header the
  caller trusted to one origin reaches another.
- Gating: the attacker must control a server in the
  redirect chain, or induce a redirect to one. The initial
  server already receives the credentials, so the leak is
  to the redirect target — the same gating as Camel #13.
- The redirect libraries are having a collective bad
  month, and superagent is the one that landed in NVD
  inside the window: axios GHSA-96x6-9jq2-jqcp (Node HTTP
  adapter forwards `Authorization`/`Cookie` to
  attacker-controlled subdomains, HIGH 8.2, published
  2026-11-28, no CVE assigned yet — stale-noted in the
  watch log, not a series entry); follow-redirects
  CVE-2026-111756 (NVD-published 2026-10-20, stale);
  HTTP::Tiny CVE-2026-7017 (NVD-published 2026-07-07,
  stale). Same family, same weeks, four libraries.
- No new issue or report was filed against superagent for
  this piece: issue #1869 is already open and the CVE is
  published. This analysis does not disturb anyone.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
