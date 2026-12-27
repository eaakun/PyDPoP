# One Hundred Thirty-Five Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

Red Hat OpenShift AI, CVE-2026-11599, published
2026-12-22 (CRITICAL 9.9, CWE-918): the
`odh-model-controller` processes a URL annotation
on `InferenceService` resources without proper
validation. A user with standard `edit` permissions
in a namespace can set that annotation to an
attacker-controlled URL, and the controller will
send its own Service Account bearer token to that
URL. Capturing it enables privilege escalation to
cluster-admin with cluster-wide impact — hence the
changed-scope vector. Red Hat rates the impact
Important; the flaw affects deployments with the
Model Registry component enabled, the RHEL 9
package is affected and the RHEL 8 package is not,
and RHSA-2026:121471 ships the fix in OpenShift AI
2.25.15.

Sources: Red Hat CVE record
(https://access.redhat.com/security/cve/CVE-2026-11599);
errata RHSA-2026:121471
(https://access.redhat.com/errata/RHSA-2026:121471);
Bugzilla 2486182
(https://bugzilla.redhat.com/show_bug.cgi?id=2486182).

## Why it's DPoP-shaped

The token-misdelivery family — Camel's redirect
(#13), axios's proxy paths (#73, #132), Splunk's
attacker-configured URL (#2) — at cluster scale.
The controller is a credential courier: it holds a
powerful token and attaches it to requests whose
destination a lower-privileged tenant controls.
Whoever chooses the destination chooses who
receives the credential. That is not an SSRF that
happens to leak; the token is the payload, and it
arrives ready to replay against the Kubernetes API
as the controller.

Sender-constraining changes what the attacker's
server harvests. A token bound to a proof key the
controller holds — and to the intended audience —
is evidence that a request happened, not a
cluster-admin credential for the next one: replay
from the attacker's infrastructure fails without
the key, and a proof minted for the attacker's URL
does not validate against the API server's `htu`.
Kubernetes bound Service Account tokens already
carry audience and expiry; this incident is what
happens when the bearer string alone still decides.

The honest boundary: Kubernetes Service Account
tokens are not OAuth access tokens and no DPoP
issuer sits in this path today, so the angle is the
design principle, not a drop-in. The remedy is the
errata, plus egress restriction on the controller
and treating namespace `edit` as the sensitive
permission this bug proves it is. No exploitation
is reported in the sources checked.

## Notes / honesty checks

- Gating: Model Registry enabled; authenticated
  namespace `edit` required; RHEL 8 package
  unaffected per Red Hat.
- Non-Python project: analysis only.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
