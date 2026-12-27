# One Hundred Thirty-Two Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

axios, GHSA-vwp8-gcp6-rrjw / CVE-2026-144328
published 2026-12-21 (HIGH): the Node.js HTTP adapter
falls back to proxy environment variables
(`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` and
lowercase forms) when a request has no `proxy`
setting — the default. Those variables are read with
plain property lookups on `process.env`, and in
Node.js a missing key is looked up on the prototype
chain. A value planted on `Object.prototype` —
`Object.prototype.HTTP_PROXY = 'http://attacker:8080'`
— is therefore treated as a real proxy setting.
Affected: axios 1.0.0–1.21.0 and 0.14.0–0.34.0;
patched in 1.22.0 and 0.36.0. It is a sibling of
CVE-2026-44494: that fix guarded the inherited
`config.proxy` read, but the environment-variable
path was never guarded.

axios does not cause the pollution; it turns an
existing prototype pollution (from a separate bug in
another dependency) into request interception. For
plain `http://` requests on all affected versions —
and `https://` on 0.x and 1.x before 1.16.1, which
send plaintext absolute-URI requests to an HTTP
proxy — the attacker's proxy receives the full
request, `Authorization` and `Cookie` headers
included, and can forge any response. On 1.16.1+,
HTTPS goes through a CONNECT tunnel with end-to-end
certificate validation, so the proxy learns only
host and port. The proxy is re-looked-up on every
redirect hop.

Sources: GitHub Security Advisory
GHSA-vwp8-gcp6-rrjw
(https://github.com/axios/axios/security/advisories/GHSA-vwp8-gcp6-rrjw);
sibling GHSA-2wqf-6cw6-52qw / CVE-2026-144326
(interceptor-option prototype reads, same batch).

## Why it's DPoP-shaped

The token-misdelivery family — axios's own
subdomain-redirect forwarding (#73), Camel (#13),
pdfmake (#122) — with a new delivery mechanism: not
a redirect, not a URL, but the ambient environment.
The application never chose a proxy; a polluted
prototype chose one for it, and every credential
the app attaches by default rode along. Defaults
are decisions, and "no proxy setting" silently
meaning "ask the prototype chain" is a decision
nobody reviewed.

Sender-constraining changes what the proxy harvests.
A DPoP-bound access token captured at the attacker's
proxy cannot be replayed from the attacker's
infrastructure without the holder's proof key; the
`Authorization` header becomes evidence of a request
that happened, not a credential for the next one.
Cookies and static API keys in the same request get
no such protection — which is precisely the
asymmetry worth noticing.

The honest boundary: this needs a pre-existing
prototype-pollution primitive in the same process;
axios alone does not get an attacker there, and on
modern 1.x the HTTPS path already limits exposure
to metadata. A captured DPoP proof also deserves
honesty: if the proxy swallows the original request
entirely, the captured token-plus-proof pair is a
single-use replay candidate inside its validity
window unless the server's `jti` cache has seen it —
sender-constraining shrinks the theft to one
request, it does not make interception free. The
patch (own-property reads, 1.22.0 / 0.36.0) is the
remedy; explicit `proxy: false` where no proxy is
intended is the belt to its suspenders.

## Notes / honesty checks

- Gating: separate prototype-pollution bug required;
  Node.js server/CLI only; explicit `proxy` config
  (including `false`) is not affected.
- No exploitation is reported in the advisory
  checked. Non-Python project: analysis only.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
