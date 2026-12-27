# Sixty-Seven Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

Fortra's Globalscape EFT uses a predictable pseudo-random number
generator when creating web authentication and session-related
tokens (CVE-2026-126783, MEDIUM 6.8, CWE-338, Fortra advisory
FI-2026-020, published 2026-11-30). An authenticated attacker can
collect tokens, recover the generator state, predict future tokens,
and use a predicted token to access another user's active web
session. Vector `CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:N` —
network-reachable, but high attack complexity (the state recovery)
and low privileges required (the attacker needs an account to
collect tokens from). Discovered 2026-11-10; the advisory names no
affected versions and no fixed version — the "Affected Products"
section is empty and the "Vulnerability Notes" section is blank,
so this piece cannot state which EFT releases are exposed or what
to upgrade to. Globalscape EFT is Fortra's managed file transfer
platform; a predicted session token is a live session in another
user's name, with file-transfer access to match.

Sources: Fortra advisory FI-2026-020
(https://www.fortra.com/security/advisories/product-security/fi-2026-020);
NVD CVE-2026-126783.

## Why it's DPoP-shaped

The forgery family's twenty-fourth occurrence — and its fourth
predictable-session-identifier specimen, after FlowIntel's bare
numeric user ID (#45), Wing FTP's derived session IDs (#50), and
Teracom's tick-counter cookie (#58). No secret was leaked, derived,
or guessed, because there was no secret at all: the session token
is the output of a PRNG whose state can be recovered from its own
outputs. A sender-constrained session token cannot be produced
from a generator state — it needs the holder's private key, which
the attacker does not have and cannot compute from collected
tokens.

## Notes / honesty checks

- The stolen credential is a web session token, not an OAuth
  access token — the angle is sender-bound issuance as the shape
  of the fix, not a pydpop plug.
- The attack is not zero-barrier: CVSS marks complexity High and
  privileges Low. The attacker needs a valid account and enough
  collected tokens to recover the generator state. Do not present
  it as unauthenticated prediction — Teracom #58 was
  unauthenticated; this one is not.
- The advisory names no affected versions and no fixed version as
  fetched (2026-12-01): "Affected Products" is empty,
  "Vulnerability Notes" is blank, and the only reference is the
  CVE record. If Fortra updates the advisory with versions, this
  piece should be updated with them. Do not invent a version
  range.
- The patch, when it lands, is a cryptographically secure RNG for
  token generation plus rotation of existing sessions; a longer
  seed on the same predictable generator is the same bug with a
  longer fuse.
- No new issue or report was filed against Fortra for this piece:
  the vendor advisory is already published. This analysis does
  not disturb anyone.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
