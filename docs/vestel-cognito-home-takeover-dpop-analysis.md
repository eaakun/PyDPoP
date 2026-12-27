# One Hundred Fifty-Two Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

Vestel Smart Life, CVE-2026-143802, published
2026-12-25 (CRITICAL 9.3): the vendor-hosted
Smart Life cloud API let an authenticated attacker
modify the client-writable `custom:record_id` AWS
Cognito attribute and thereby take control of
another customer's home — viewing rooms, home
members and devices, controlling devices, creating
home invitations, and obtaining authorization
codes for third-party integrations. Affected
accounts are Vestel Smart Life accounts in Turkey
created before 2024-04-15.

Sources: NVD record for CVE-2026-143802; vendor
advisory VSA-5 and researcher advisory TAJ-2026-005
as referenced from the NVD record.

## Why it's DPoP-shaped

The identity the backend trusted was a string the
client could write. `custom:record_id` was treated
as the binding between an authenticated user and a
home, but it lived in a client-writable attribute,
so the binding was whatever the caller said it
was. Everything downstream — device control,
invitations, authorization codes for third-party
integrations — was then issued correctly, to the
wrong principal. That last part is why this
belongs in the series: once authorization codes
are minted into an attacker-controlled context,
the tokens that follow are legitimate, scoped, and
fully usable.

The honest boundary: DPoP does not fix this.
Sender-constraining the resulting tokens would
bind them to the attacker's key, because the
attacker is who the system believed it was issuing
to. The fix is server-side, immutable identity
binding — home membership decided by the backend,
never by a client-writable attribute. Binding
still matters one step later: tokens issued to
the *real* owner, if stolen, should not replay
from a stranger's machine. But no token control
rescues an identity layer that lets the caller
name whose home it is. No exploitation is
reported in the sources checked.

## Notes / honesty checks

- Gating: authenticated attacker; affected scope
  is Turkish Smart Life accounts created before
  2024-04-15, per the record.
- Vendor cloud backend: analysis only, no library
  pitch.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
