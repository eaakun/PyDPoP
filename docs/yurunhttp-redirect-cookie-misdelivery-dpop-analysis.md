# One Hundred Seven Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

YurunHttp, the PHP HTTP client for Curl and Swoole
coroutine environments (maintained since 2017), shipped
two credential-misdelivery flaws in one release, both
published 2026-12-14 and fixed in 5.1.1 (commit
43cde7bd):

- CVE-2026-151178 (HIGH 8.2, CWE-522): the Curl handler
  forwards `Authorization` headers, basic credentials,
  and cookies to redirect targets on other hosts. A
  server the client was told to trust — or one that can
  inject a redirect into its responses — returns a 3xx
  to an attacker host and collects the bearer token,
  API key, or basic credentials the client attached for
  the original destination.
- CVE-2026-151179 (HIGH 8.3, CWE-201): the
  `CookieManager` stores `Set-Cookie` values without
  recording the originating host, so host-only cookies
  are sent to every host the client later contacts —
  session cookies issued by one service are presented
  to unrelated servers, and a malicious server can
  plant cookies for unrelated domains through unchecked
  `Domain` attributes.

Sources: NVD CVE-2026-151178 / CVE-2026-151179
(https://nvd.nist.gov/vuln/detail/CVE-2026-151178,
https://nvd.nist.gov/vuln/detail/CVE-2026-151179);
fix commit and release
(https://github.com/Yurunsoft/YurunHttp/commit/43cde7bd9ef345330e90eec95a83005b17c9c1f4,
https://github.com/Yurunsoft/YurunHttp/releases/tag/v5.1.1).

## Why it's DPoP-shaped

The token-misdelivery family again — the same shape as
Apache Camel's redirect re-attachment (series #13),
superagent's cross-origin forwarding (#72), axios's
subdomain redirect (#73), and the MCP Inspector's EMA
credential forwarding (#99) — now in the PHP/Swoole
ecosystem, and doubled: one flaw leaks credentials
along a redirect chain, the other leaks them across
unrelated requests through a cookie jar with no origin
memory. In both, the credential is a bearer string, so
whoever receives it can replay it against the real
service. A sender-constrained token captured this way
is inert: the attacker holds the string but not the
proof key, and the resource server rejects the
presentation. Misdelivery becomes a disclosure of a
dead string instead of a working credential.

The honest boundary: YurunHttp is a PHP project, and
much of what it forwards — basic credentials, static
API keys, session cookies — is not DPoP-issuable at
all. Sender-constraining protects only the OAuth
access-token portion of the traffic. The actual fix is
5.1.1: strip credentials on cross-host redirects and
bind cookies to their origin host, the way browsers
and mature HTTP clients already do.

## Notes / honesty checks

- Both CVEs were published 2026-12-14 with the fix
  already released; no exploitation is reported in the
  records checked.
- Gating: the redirect flaw needs the client to request
  an attacker-influenced URL or a trusted server that
  redirects cross-host; the cookie flaw needs the same
  client instance to talk to both the issuing host and
  an attacker-observed host.
- No new issue or report was filed against YurunHttp
  for this piece: the fix is shipped.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
