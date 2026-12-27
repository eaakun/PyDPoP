# One Hundred Five Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

External Secrets Operator for Red Hat OpenShift could be
made to mail its own cluster credentials to an attacker.
CVE-2026-130877 (CRITICAL 9.9, NVD published 2026-12-12,
Red Hat RHSB-2026-022): an authenticated user with
permission to manage secret resources could configure
provider settings that force the controller to send its
internal service account token to an attacker-controlled
destination. The intercepted token is a bearer credential
for the cluster API — whoever holds the string holds the
controller's privileges, up to full cluster administrator.

Sources: NVD CVE-2026-130877
(https://nvd.nist.gov/vuln/detail/CVE-2026-130877);
Red Hat advisory
(https://access.redhat.com/security/cve/CVE-2026-130877).

## Why it's DPoP-shaped

The token-misdelivery family again — Bruno's clone-host
token (#98), a2a-java's cross-origin Authorization
forwarding, axios's subdomain forwarding — this time at
cluster-admin altitude: a privileged controller attaches
its bearer token to a destination a lower-privileged
tenant chose, and the token's value survives the trip
intact because possession is the whole proof. A
sender-constrained credential captured this way is inert
at the attacker's endpoint; an audience-restricted one
is inert everywhere except the API it was minted for.
Kubernetes service account tokens already support
audience binding — the failure here is a controller
handing a broadly-valid string to a tenant-chosen URL.

The honest boundary: Kubernetes SA tokens are not
RFC 9449 DPoP tokens, and the API server does not accept
proof-of-possession presentation for them — the angle is
the sender/audience-constraint pattern, not a drop-in
fix. The fix is Red Hat's operator update and, until
then, restricting who can create SecretStore /
ExternalSecret resources.

## Notes / honesty checks

- Gating is real: the attacker needs authenticated
  permission to manage secret resources, and reporting
  around the Bugzilla entry ties reproduction to a
  specific provider configuration (legacy Akeyless
  `authSecretRef` with `accessType=k8s`, operator 1.2.1).
  This is a tenant-to-cluster-admin escalation, not an
  unauthenticated break.
- NVD names no fixed version; check the Red Hat
  advisory for the patched operator build. No public
  PoC or in-the-wild exploitation was reported as of
  2026-12-13.
- No new issue or report was filed for this piece: the
  vendor advisory is published.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
