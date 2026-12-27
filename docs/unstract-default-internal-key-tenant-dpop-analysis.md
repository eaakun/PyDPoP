# One Hundred Thirty-Three Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

Unstract before 0.207.0, GHSA-m93w-76h8-p2m2
published 2026-12-14, CVE-2026-156184 published to
NVD 2026-12-21 (HIGH 8.7 in the NVD record; the
GHSA itself scores it MEDIUM 5.3 — the disagreement
is noted, not smoothed over): the shipped default
`INTERNAL_SERVICE_API_KEY` authenticates the whole
`/internal/` API, and the tenant is taken from a
caller-supplied `X-Organization-ID` header.

One request — `Authorization: Bearer <the sample.env
default>` plus any organisation ID, which appears in
the web app's own URLs — is treated as a fully
authenticated service-to-service call, and the
internal views return that organisation's records.
The setup script copies the default verbatim into
`.env` on first run and does not rewrite it, unlike
the encryption key and default user password, which
the same block does regenerate. Nothing binds the
caller to the organisation it names; nothing
distinguishes a worker from an outsider holding the
published default. Fixed in 0.207.0.

Sources: GitHub Security Advisory
GHSA-m93w-76h8-p2m2
(https://github.com/Zipstack/unstract/security/advisories/GHSA-m93w-76h8-p2m2);
NVD CVE-2026-156184
(https://nvd.nist.gov/vuln/detail/CVE-2026-156184).

## Why it's DPoP-shaped

Two failures stacked. The first is the default-
credential family — Vanus (#12), Agenta (#123): a
bearer string printed in the repository is not a
credential, it is a password the whole internet
shares. The second is the one worth naming on its
own: even with a rotated key, the design lets the
*caller* assert which tenant it speaks for, in a
header, with the shared string as the only check.
That is a binding failure — credential and tenant
are never tied together, so possession of one string
is possession of every tenant. It is the same shape
as a2a-java's cross-agent bearer disclosure (#120),
where the credential followed a name anyone could
claim.

Sender-constraining attacks both layers. A
service credential bound to a keypair makes the
published default worthless on its own — presenting
it requires a proof only the real worker can sign —
and a proof bound to method, URL, and (in a
well-designed internal API) the tenant claim makes
"trust me, I'm organisation X" a statement the
caller has to cryptographically own, not a header
it types.

The honest boundary: this is a static internal API
key, not an OAuth access token, and the primary
fixes are the ones that shipped — rotate/regenerate
the default at setup, and scope internal credentials
per tenant or derive the tenant from the credential,
never from the caller. Severity scoring genuinely
disagrees between GHSA (5.3) and NVD (8.7); the
mechanism, not the number, is the lesson. The
transferable rule: a shared secret plus a
caller-asserted identity is authentication theater —
bind the credential to a holder and the holder to a
scope, or admit the endpoint is public.

## Notes / honesty checks

- Gating: deployments that kept the shipped default
  key; organisation IDs are visible in app URLs.
- No exploitation is reported in the advisory
  checked; disclosure lag noted — GHSA 2026-12-14,
  NVD 2026-12-21.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
