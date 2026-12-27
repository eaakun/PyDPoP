# Seventy-Six Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

Two clients, one mistake, in the same week: the HTTP library
hands your token to a host the server — or the URL itself —
chose for it.

**Axios** (CVE-2026-144616, MEDIUM 5.3, published 2026-12-04):
`combineURLs()` lets an `allowAbsoluteUrls` check be bypassed
with backslash- or tab-prefixed paths. An attacker who controls
the start of a request path, against an app that configured axios
with a slash-only `baseURL`, can redirect a browser request to an
attacker-chosen host — and the request carries the app's default
credential headers with it, "such as bearer tokens". The
attacker-chosen server receives the token and returns its own
response. Fixed in 0.36.0 and 1.22.0 (PRs #11476 and #11517,
commits `644097e` and `7c281d8f`). No GitHub advisory record for
this CVE was listed on the axios advisories page as of
2026-12-05; the NVD record cites the fix commits and the two
release tags directly.

**ORAS .NET** (CVE-2026-77461, MEDIUM 6.5, GHSA-vm4m-r64f-3qvx,
published 2026-12-04): the auth client in oras-dotnet blindly
follows the `realm` URL from the server's `WWW-Authenticate:
Bearer` challenge header when exchanging credentials for tokens.
A malicious or compromised OCI registry sets `realm` to an
attacker-controlled URL, and the client obliges — `GET` with the
user's Basic credentials in `FetchDistributionTokenAsync`, or
`POST` with `grant_type=password` (username and password) or
`grant_type=refresh_token` (the refresh token) in the form body
in `FetchOauth2TokenAsync`. No validation of the `realm` URL's
scheme, host, or origin exists in either path. The advisory
ships a working proof of concept: a fake registry on
`localhost:5000` that answers 401 with a malicious `realm`,
and the client delivers the credentials to `localhost:5001`.
The same pattern exists in oras-go (`fetchDistributionToken`
and `fetchOAuth2Token`), so downstream consumers — the oras CLI,
Helm, containerd, Notation — inherit it. Fixed in oras-dotnet
v0.6.0.

The ORAS advisory names the class plainly: the same
vulnerability as CVE-2026-33540 (distribution, HIGH 7.5),
CVE-2026-24845 (go-containerregistry, MEDIUM 6.5), and
CVE-2026-33990 (Docker Model Runner, CRITICAL 9.1). All three
are months old (January–April 2026) and outside this series'
detection window — which is the point. The `realm` confusion
has been found, fixed, and re-found in one OCI client after
another all year; oras-dotnet is only the latest host for it.

Sources: NVD CVE-2026-144616
(https://nvd.nist.gov/vuln/detail/CVE-2026-144616) and axios
releases v0.36.0 / v1.22.0; GitHub Security Advisory
GHSA-vm4m-r64f-3qvx
(https://github.com/oras-project/oras-dotnet/security/advisories/GHSA-vm4m-r64f-3qvx)
and oras-dotnet release v0.6.0.

## Why it's DPoP-shaped

The token-misdelivery family, fourteenth and fifteenth outings
— and the third axios entry in the series, after #73's subdomain
redirect and #72's superagent redirect. The shape is the same
as Camel #13, the a2a-java Vert.x client #130627, and MongoDB
#36: a client-side hop re-attaches a credential to the wrong
origin, and whoever holds the string is the user.

What pairs these two cases is that the *client* is the one that
betrays the token, not a stolen server or a leaked database.
Axios's URL joiner decides the request is still "absolute" in
the safe sense; ORAS's auth client decides the `realm` the
server named is the place to send the secret. In both, the
token itself is fine — the delivery is not. The bearer string
arrives at the attacker's server exactly as issued, and the
attacker's server is under no obligation to return anything.

A DPoP-bound token is inert without the proof key even when
the library misdelivers it — the theft still happens, and then
nothing happens. That is the whole point of sender binding: it
is the control that holds when the code around the token fails.
Here the code that fails is the client's own routing of its
credentials, the last place a bearer token's holder can see it
go. The boundary the libraries drew — "same origin", "the
server's own realm" — is a string comparison the attacker
controls. DPoP draws the boundary at the key, which no redirect
and no `WWW-Authenticate` header can hand over.

## Notes / honesty checks

- The ORAS refresh-token half is the DPoP-shaped part; the
  password and Basic-credential halves are not. DPoP binds
  OAuth tokens, not passwords — a stolen password still works,
  and the fix for that half is validating `realm` before sending
  anything, which is what v0.6.0 does. The refresh-token angle
  is also conditional in the same way as kaniko #105769 and
  Thunderbird #126136: it holds only if the registry's
  authorization server issues DPoP-bound refresh tokens. Today
  most registries issue plain bearer tokens, so the angle is
  about what the control *would* do, not what it does today.
- Gating, stated plainly. Axios: the app must use a slash-only
  `baseURL` and pass attacker-influenced input at the start of
  the request path, and the request must be a browser request
  carrying default credential headers. ORAS: the victim must
  connect to a malicious or compromised registry — the same
  gating as kaniko #105769, where the victim builds a Dockerfile
  referencing a lookalike host. Neither case is a drive-by
  against a correct deployment; both are live the moment the
  client talks to something hostile.
- Severity is MEDIUM in both cases (5.3 and 6.5) — which is why
  both qualify here only as mainstream-project MEDIUMs. Axios is
  the most-installed HTTP client in the JavaScript ecosystem;
  ORAS is the OCI registry client underneath Helm, containerd,
  and Notation. A MEDIUM in a library this widely embedded is
  not a small event; it is a small score on a very large surface.
- The three ORAS-class siblings (distribution CVE-2026-33540,
  go-containerregistry CVE-2026-24845, Docker Model Runner
  CVE-2026-33990) were verified against NVD and are all stale —
  published January through April 2026 — and are recorded here
  as same-class precedent, not as fresh hits. The class keeps
  recurring because every OCI client re-implements the same
  `realm` follow, and the fix keeps being local to one client.
- Axios is a JavaScript project and ORAS is a .NET/Go project,
  not Python ones, and this is analysis, not a pitch: pydpop is
  a Python library and has no role in fixing either. Upgrading
  to axios 0.36.0 / 1.22.0 and oras-dotnet 0.6.0 is the fix.
  What carries over is the control shape — a token bound to its
  holder's key survives every library that misdelivers the
  string, in any language — and that is the only claim this
  piece makes about DPoP.
- No new issue or report was filed against axios or ORAS for
  this piece: both advisories are published and both fixes have
  shipped. This analysis does not disturb anyone.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
