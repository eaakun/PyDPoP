# One Hundred Twenty-Two Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

pdfmake 0.3.8 through 0.3.16, disclosed 2026-12-18
(CVE-2026-155673, HIGH 8.2 CVSS v4.0 / MEDIUM 5.9
v3.1, CWE-200): `fetchUrl()` in `src/URLResolver.js`
resent caller-supplied headers to cross-origin
redirect targets. An attacker who controls or can
induce a redirect from a credential-bearing resource
— the kind of fetch an application makes to pull an
image or font into a generated PDF, with
`Authorization` or `Cookie` headers attached for the
original origin — captures those headers at the
redirect target and reuses them against the original
service. A patch commit exists
(e328d69e23fc1dd5d3722fac603bcacbd2c0b9fe); no fixed
release is named in the record checked.

Sources: NVD CVE-2026-155673
(https://nvd.nist.gov/vuln/detail/CVE-2026-155673);
VulnCheck advisory
(https://www.vulncheck.com/advisories/pdfmake-0.3.8-through-0.3.16-credential-header-disclosure-via-cross-origin-redirect).

## Why it's DPoP-shaped

The token-misdelivery family, HTTP-client edition —
the same shape as Apache Camel (#13), axios (#73),
YurunHttp (#107), and Eclipse Grizzly (#113), now in
a PDF library nobody thinks of as a credential
carrier. That is exactly the point: any code path
that attaches an `Authorization` header and then
follows redirects is a credential-delivery mechanism
waiting for a `Location:` header. The header was
scoped by the caller's intent to one origin; the
library treated it as scoped to the request, and
the request moved.

Sender-constraining changes what the redirect
target receives. A DPoP-bound access token
(RFC 9449) captured this way is a dead string:
presenting it to the original service requires a
proof signed by the holder's private key, bound to
the method and URL, which the redirect never
carried. The header leak still needs its patch —
strip credential headers on cross-origin redirects —
but it stops being a replayable identity.

The honest boundary: pdfmake is a JavaScript
library and the leaked material may be cookies or
static credentials that were never DPoP-issuable;
sender-constraining only covers OAuth access tokens
issued to a DPoP-capable client. The attack also
needs a credential-bearing fetch whose redirect the
attacker controls or induces, which the CVSS
vectors reflect. The lesson is the recurring one:
credentials must be bound to an origin at every
hop, and where the token itself cannot tell its
holder from its thief, every hop is a theft
opportunity.

## Notes / honesty checks

- Gating: the application must pass credential
  headers to a pdfmake URL fetch, and the attacker
  must control or induce the cross-origin redirect.
- No exploitation is reported in the records checked;
  no fixed release named as of 2026-12-19, only the
  patch commit.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
