# One Hundred Thirty-Eight Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

BusyBox httpd, CVE-2026-157324, published
2026-12-22 (HIGH 8.3 CVSS 4.0 / MEDIUM 6.5 CVSS
3.1, CWE-15): versions 1.31.0 through 1.38.0
convert incoming request headers into CGI
environment variables without excluding the
`Proxy:` header, so an unauthenticated remote
attacker can set `HTTP_PROXY` for CGI scripts by
simply sending that header. CGI scripts that make
outbound HTTP requests then route them — credentials
included — through an attacker-controlled proxy.
It is the httpoxy shape, a decade on, in the web
server that ships inside embedded Linux everywhere.
No fixed release is named in the record checked;
the proposed upstream fix is to skip the `Proxy:`
header when exporting the CGI environment.

Sources: VulnCheck advisory
(https://www.vulncheck.com/advisories/busybox-httpd-1.31.0-through-1.38.0-http-proxy-injection-via-proxy-header);
upstream issue
(https://github.com/vda-linux/busybox_mirror/issues/70);
code reference
(https://github.com/vda-linux/busybox_mirror/blob/1_38_0/networking/httpd.c#L2719-L2744).

## Why it's DPoP-shaped

Yesterday's axios entry (#132) was a proxy chosen
by a polluted prototype; today's is a proxy chosen
by a request header. The delivery mechanism keeps
changing — redirect, environment, header — and the
payload never does: whatever credential the
outbound request attaches by default rides to
whoever controls the path. Ambient configuration
is an attack surface precisely because nobody
reviews the settings nobody set.

Sender-constraining changes what the proxy
harvests. A DPoP-bound access token captured at
the attacker's proxy cannot be replayed from the
attacker's infrastructure without the holder's
proof key, and a proof minted for the proxied
request binds its method and target URI, so it
does not transplant to a different call. Static
API keys and cookies in the same request get no
such protection — the asymmetry is the point.

The honest boundary: this needs CGI enabled and a
script that makes credentialed outbound requests
honoring `HTTP_PROXY`; many BusyBox httpd
deployments have neither. A captured token-plus-
proof pair swallowed whole is also a single-use
replay candidate inside its validity window unless
the server's `jti` cache has seen it. Strip or
reject the `Proxy` header at any fronting proxy
until a fixed release lands. No exploitation is
reported in the sources checked.

## Notes / honesty checks

- Gating: CGI enabled; outbound requests from CGI
  scripts; attack complexity high in the CVSS
  vector for exactly these reasons.
- Non-Python project: analysis only.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
