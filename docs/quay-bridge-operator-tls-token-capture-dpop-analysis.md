# One Hundred Thirty-One Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

Red Hat Quay's quay-bridge-operator, CVE-2026-85465
published 2026-12-21 (HIGH 7.4, Red Hat "Important",
CWE-295): the operator's Quay API client
unconditionally disables TLS certificate verification,
even when configured to enforce secure connections —
and even while carrying a Quay superuser token. Red
Hat's statement is blunt: the risk is present in all
deployments where a `QuayIntegration` CR exists,
because the insecure behavior is hard-coded. No
mitigation meeting Red Hat's criteria is available.

An attacker capable of network interposition between
the operator and the Quay API presents any
certificate, terminates the connection, and captures
the superuser token in transit. With it: create,
read, or delete any organization, repository, or
robot account in the target Quay instance. This is
the sequel nobody wanted to #126, where Quay's own
OAuth scope handling and a logged builder JWT were
the story; this time the token is taken off the wire.

Sources: Red Hat CVE-2026-85465
(https://access.redhat.com/security/cve/CVE-2026-85465);
NVD CVE-2026-85465
(https://nvd.nist.gov/vuln/detail/CVE-2026-85465);
Bugzilla 2528215 (referenced in the NVD record).

## Why it's DPoP-shaped

The token-capture-in-transit family — mcp-remote
cleartext (#6), req_llm WebSocket bearer theft
(#18) — with an operator twist: the client that
skips verification is not a browser or a CLI, it is
infrastructure automation holding the most powerful
credential in the system, on a schedule, forever. A
configuration flag that says "enforce secure
connections" while the code hard-codes the opposite
is worse than no flag: it converts an operator's
correct decision into false assurance.

Sender-constraining changes what interposition
delivers. A captured superuser token that is
DPoP-bound is a dead string at the attacker's
machine: replaying it against the Quay API requires
a proof signed by the operator's private key. The
MITM still sees traffic metadata and can drop or
delay requests — availability is not saved — but
the captured credential stops being full
administrative control of the registry.

The honest boundary: the Quay superuser token is a
static platform credential, not an OAuth access
token an issuer binds today, and DPoP does not fix
disabled certificate verification — honoring the
TLS configuration (and failing closed) is the patch.
Attack complexity is high: interposition position is
required. The transferable rule: the more powerful
and long-lived the credential a client carries, the
less acceptable "verify: false" becomes — and a
credential that only its holder can present caps
the damage when verification fails anyway.

## Notes / honesty checks

- Gating: a `QuayIntegration` CR must exist and the
  attacker needs network interposition position
  (AC:H in the CVSS vector).
- No exploitation is reported in the advisory
  checked; Red Hat lists no qualifying mitigation
  as of 2026-12-22.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
