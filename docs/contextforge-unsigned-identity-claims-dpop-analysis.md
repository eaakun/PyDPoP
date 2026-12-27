# One Hundred Forty-Two Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

IBM ContextForge MCP Gateway, CVE-2026-130570
(HIGH 7.4, CWE-347; IBM bulletin 2026-12-14, CVE
in NVD 2026-12-23): versions 1.0.0 through 1.1.1,
fixed in 1.1.2. The gateway's identity-propagation
feature forwards caller identity to upstream MCP
servers as signed claims — but the HMAC-SHA256
signature covers only the user ID and email
address. Teams, roles, and administrator flags
travel as unsigned headers, and the signed portion
has no expiry. An attacker who can intercept or
replay the identity headers can rewrite the
privilege fields and replay the result
indefinitely. When no dedicated signing secret is
configured, the gateway's token signing key is
reused for the claims signature.

Sources: IBM security bulletin
(https://www.ibm.com/support/pages/node/7300257);
NVD record for CVE-2026-130570.

## Why it's DPoP-shaped

Identity propagation is where MCP gateways mint
their own bearer tokens and call them headers.
The upstream server cannot distinguish "the
gateway asserted this admin flag" from "someone
typed this admin flag next to a valid signature
over two other fields" — the signature authenticates
the envelope's least sensitive contents. No expiry
completes the shape: a captured header set is a
permanent credential, replayable across sessions,
exactly the failure sender-constraining exists to
kill.

The DPoP pattern applied here is per-request
proof, not per-identity assertion: sign every
claim that carries authority, bind the assertion
to method, target, and a short validity window
with a `jti`, and — where the original caller
holds a key — let the upstream verify the caller's
own proof rather than trusting a gateway-minted
string. A replayed header set then fails on
freshness alone, and a tampered role fails on
coverage.

The honest boundary: attack complexity is high in
IBM's vector — the attacker needs a position to
intercept or replay gateway-to-upstream traffic,
which a correctly segmented deployment denies.
DPoP also does not decide the trust question:
if the upstream trusts the gateway's key, a
compromised gateway still mints admins. Upgrade
to 1.1.2, or disable claim signing
(`IDENTITY_SIGN_CLAIMS=false`) / identity
propagation until you can. Sibling CVEs in the
same NVD batch (issuer-trust impersonation,
cross-tenant A2A credential use, team-scope and
session-invalidation gaps) are authorization
failures of a different shape and are not covered
here.

## Notes / honesty checks

- Gating: identity propagation enabled with claim
  signing; intercept/replay position on the
  gateway-to-upstream path (AC:H).
- Non-Python project: analysis only.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
