# One Hundred Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

Pangolin — the self-hosted tunneling and identity-aware
proxy — let an unauthenticated client read another
organization's decrypted browser-gateway `authToken`.
CVE-2026-149952 (HIGH 8.7 in NVD; GHSA-644r-xxfr-r2cx,
fixed in 1.27.2): the dashboard's `/rdp`, `/ssh`, and
`/vnc` pages chose the gateway resource from a
client-supplied `p-host` header, with no session or
resource authorization check, and the shipped Traefik
configuration neither set nor stripped that header. An
attacker who knows a resource's domain requests the
dashboard's `/rdp` page with `p-host` set to it; the
internal API looks the target up across all
organizations, decrypts its server-generated `authToken`,
and returns it with the target's internal IP and port.
Affects Pangolin 1.19.3 before 1.27.2.

The token was encrypted at rest and decrypted on demand
— for whoever asked, with the right header. Encryption
protected the database; the page handed out the plaintext.

Sources: NVD CVE-2026-149952
(https://nvd.nist.gov/vuln/detail/CVE-2026-149952);
GitHub advisory GHSA-644r-xxfr-r2cx
(https://github.com/fosrl/pangolin/security/advisories/GHSA-644r-xxfr-r2cx).

## Why it's DPoP-shaped

The stored-token disclosure family: a live credential,
readable through an ordinary feature by someone with no
right to it, then replayed as the gateway identity. A
sender-bound gateway token disclosed this way is inert —
the attacker holds the string but not the proof key, and
the internal target rejects presentation without proof
of possession. The missing authorization check remains
a bug; it stops being a skeleton key.

The honest boundary: Pangolin's gateway `authToken` is
not an RFC 9449 OAuth access token, and DPoP as written
binds access tokens — the angle is the
proof-of-possession pattern for session/gateway
credentials. The fix is the one 1.27.2 ships: authorize
the session and the resource before decrypting anything,
and stop trusting a client-supplied host header.

## Notes / honesty checks

- Gating: the attacker must know the target resource's
  full domain. No account or session is required.
- Retrospective CVE publication: the advisory published
  2026-11-30 (rated medium there; NVD scores it HIGH
  8.7); the CVE record published 2026-12-11. Only
  pre-1.27.2 deployments are still exposed.
- Pangolin is a TypeScript project; pydpop is a Python
  library with no role in fixing it. Upgrading to
  1.27.2 is the fix.
- No new issue or report was filed against Pangolin
  for this piece: the advisory is published and the
  patch is shipped.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
