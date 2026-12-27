# One Hundred Fifty-Four Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

Aviwest (Haivision) Streamhub, CVE-2026-150062,
published 2026-12-26 (CRITICAL 9.8): Streamhub
before 4.0.0 allowed authentication bypass — a
hardcoded value could be used to forge a JWT,
granting administrative access to the Streamhub's
WebSocket resources, exposing configuration data
and the ability to affect the system.

Sources: NVD record for CVE-2026-150062; Haivision
vulnerability listing as referenced from the NVD
record.

## Why it's DPoP-shaped

This is the forged-token family at its purest: the
signing secret is not stolen, leaked, or guessed —
it ships with the product. Anyone who knows the
hardcoded value mints admin JWTs at will, and the
server cannot distinguish them from its own,
because cryptographically they *are* its own. No
theft, no replay window, no expiry pressure: the
bearer string is forgeable by construction.

The honest boundary: DPoP does not rescue a broken
issuer. If the server accepts forged JWTs, it will
accept a forged JWT carrying the attacker's own
confirmation key, and every proof will verify
beautifully. Sender-constraining assumes the token
was issued to the right holder by a trustworthy
issuer; a hardcoded signing value voids that
assumption at the root. The fix is per-device
secret generation and rotation, full stop. Binding
is the control for the day a *legitimately issued*
token leaks — it is not a substitute for keeping
the minting key secret. No exploitation is
reported in the sources checked.

## Notes / honesty checks

- Gating: none beyond network reachability of the
  WebSocket resources, per the record's vector
  (unauthenticated, low complexity).
- Broadcast appliance firmware: analysis only, no
  library pitch.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
