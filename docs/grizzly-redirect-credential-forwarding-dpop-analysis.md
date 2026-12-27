# One Hundred Thirteen Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

Eclipse Grizzly Async HTTP Client (AHC,
`org.glassfish.grizzly:grizzly-http-client`), disclosed
2026-12-16 (CVE-2026-104654, HIGH 8.2): in versions
before 5.0.1, when redirect following is enabled and a
server redirects a request to a different origin
(scheme, host, or port), the Grizzly provider sent the
original request's `Authorization` and
`Proxy-Authorization` headers, its cookies, and its
authentication realm to the redirect target.

A server that redirects to an attacker-controlled host
— for example through an open redirect on a trusted
API — could thus collect the client's credentials:
bearer <redacted>, Basic credentials, or session
cookies, delivered by the client itself to an untrusted
third party. Fixed in Grizzly AHC 5.0.1 ("improve
request header handling when following HTTP
redirects", PR #185).

Sources: NVD CVE-2026-104654
(https://nvd.nist.gov/vuln/detail/CVE-2026-104654);
Grizzly AHC 5.0.1 release notes
(https://github.com/eclipse-ee4j/glassfish-grizzly-ahc/releases/tag/5.0.1).

## Why it's DPoP-shaped

The token-misdelivery family again, this time in a
mainstream Java HTTP client — the same shape as axios
forwarding `Authorization` to attacker subdomains
(series #73), a2a-java's Vert.x client replaying the
Bearer header across origins (#72), and YurunHttp's
cross-host redirect forwarding (#107). The redirect is
the one moment where the client, not the attacker,
decides where the credential goes next, and "strip
credentials on cross-origin redirect" is the rule
browsers settled long ago. Server-side HTTP clients
keep relearning it one CVE at a time.

A sender-constrained token changes what the redirect
target receives. If the `Authorization` header carries
a DPoP-bound access token, the attacker host gets a
string it cannot present: using it at the real
resource server requires a proof signed with the
holder's private key, bound to the target URI and
method. Even a forwarded DPoP proof header does not
help — it was minted for the original `htu`, and a
verifier checking the proof against the request it
actually received rejects it. The misdelivery still
happens; the delivered artifact is inert.

The honest boundary: DPoP covers only the OAuth
access-token slice of what Grizzly leaked. Basic
credentials, session cookies, and `Proxy-Authorization`
are bearer-equivalent strings with no proof-of-
possession story, and a Java client is not retrofitted
by a Python library. The fix that matters today is
the upgrade to 5.0.1, and the general rule for every
HTTP client: credentials are origin-scoped, and a
redirect to a new origin starts with a clean header
set unless the application explicitly re-attaches
them.

## Notes / honesty checks

- Gating: redirect following must be enabled, and the
  attacker needs a redirect from a host the client
  sends credentials to (e.g. an open redirect), or
  control of such a host.
- The CVE record names bearer <redacted> explicitly
  among the exposed credentials; no exploitation is
  reported in the records checked.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
