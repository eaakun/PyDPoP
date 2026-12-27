# One Hundred Forty-Eight Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

Netskope Private Access, CVE-2026-155451,
published 2026-12-24 (HIGH 8.3): a Broken Object
Level Authorization flaw in the NPA enrollment
endpoint, where JWT claims are not validated
properly for the requested user. A successful
exploit can provide access to the NPA user
certificates of another user in the tenant and
may allow establishing new NPA tunnels as that
user. Affects NPA versions before R143;
Netskope advisory NSKPSA-2026-009.

Sources: NVD record for CVE-2026-155451;
Netskope security advisory
(https://www.netskope.com/resources/netskope-resources/netskope-security-advisory-nskpsa-2026-009).

## Why it's DPoP-shaped

Enrollment is where a token becomes a durable
identity: present a JWT, receive a user
certificate, and thereafter the certificate —
not the token — is what the tunnel trusts. The
flaw is a binding failure at exactly that seam.
The endpoint accepted a token whose claims did
not establish that the presenter was the user
being enrolled, so one user's credential could
mint another user's certificate. The stolen
artifact is worse than a stolen access token:
certificates are long-lived, and a tunnel
established with one looks like the victim
connecting.

Sender-constraining is designed for this seam.
If the enrollment request must carry a proof
signed by the key the resulting credential is
bound to — and the JWT's subject is checked
against the user being enrolled — then a token
copied from elsewhere, or a token for a
different subject, cannot be exchanged for
someone else's certificate. Proof-of-possession
at issuance time is what stops a bearer string
from being laundered into a durable identity.

The honest boundary: the fix is claim validation
in the enrollment endpoint — subject, audience,
and tenant checked against the requested user —
and DPoP does not substitute for it. An attacker
presenting their own valid token for their own
enrollment is legitimate; the flaw was letting
the requested user and the token's subject
diverge. No exploitation is reported in the
sources checked.

## Notes / honesty checks

- Gating: attacker needs a token the endpoint
  accepts and a target user in the same tenant;
  the record does not state the exact claim
  checks that were missing.
- Proprietary product: analysis only, no
  library pitch.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
