# Seventy-One Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

Kiali — the observability console for Istio service meshes —
shipped an endpoint that mailed its own credential to whoever
asked (CVE-2026-136612, HIGH 8.8, published 2026-12-02).
`POST /api/tracing/check` accepts a caller-supplied tracing
configuration, including the destination URL, and sends
Kiali's own ServiceAccount token to that destination. The
only authorization required is the ability to view the
control-plane namespace; a user with that permission can
direct the ServiceAccount credential — which holds
cluster-wide permissions, including patching deployments —
to a host they control. The same endpoint has a second
mouth: sending the literal obfuscation placeholder as the
authentication token causes it to return the real
operator-configured tracing credential to a caller-chosen
URL. Fixed in Kiali 2.17.17 for Red Hat OpenShift Service
Mesh 3.2 (RHSA-2026:107028, issued 2026-12-02); upstream
shipped the v2.35.1 security release the same day.

Sources: NVD CVE-2026-136612; RHSA-2026:107028
(https://access.redhat.com/errata/RHSA-2026:107028); upstream
release v2.35.1
(https://github.com/kiali/kiali/releases/tag/v2.35.1).

## Why it's DPoP-shaped

The token-misdelivery family, eleventh outing — the shape
the series first met in Splunk #2, then in Camel #13, Obot
#43, Pomerium #49, and nanobot #61: a live bearer token
delivered to an attacker-chosen host by the victim's own
software. Camel's redirect re-attached `Authorization:
Bearer` to the wrong origin; the a2a-java Vert.x client
forwarded it across a cross-host redirect; here Kiali
itself posts its ServiceAccount token to a URL the caller
supplies. The direction of travel differs — server-side
misdelivery rather than a client following a redirect —
but the failure is identical: the credential is a bearer
string, and any host that receives the string can spend
it. A sender-bound service credential breaks that
equivalence: presented from the attacker's host without
the proof key, the stolen token is inert, and the
misdelivery degrades from cluster compromise to a failed
request.

## Notes / honesty checks

- Kubernetes ServiceAccount tokens are not DPoP-issued
  today — the angle is sender binding as the structural
  fix, not a pydpop plug. The primary fix is destination
  validation on `/api/tracing/check`: never send a
  credential to a caller-supplied URL. Both halves are
  needed: close the door, and make the next misdelivered
  key useless.
- The attacker is not unauthenticated: the endpoint
  requires view permission on the control-plane namespace.
  That is a low bar inside a cluster — any namespace
  viewer — but it is a bar. Do not present this as an
  unauthenticated remote takeover.
- The same RHSA bundles an older, stale cousin:
  follow-redirects CVE-2026-111756 (information disclosure
  via array-formatted headers during cross-origin
  redirects, NVD-published 2026-10-20) — the redirect
  libraries keep leaking credentials in the same weeks
  that superagent #72 lands. The family is having a
  season, not a single bad day.
- No new issue or report was filed against Kiali for this
  piece: the fix is shipped and the CVE is published. This
  analysis does not disturb anyone.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
