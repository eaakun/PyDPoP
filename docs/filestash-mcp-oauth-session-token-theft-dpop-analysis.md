# Sixty-Nine Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

Filestash — the open-source universal file management platform
("for humans and agents", 14,950 stars) — shipped an MCP OAuth
flow whose `redirect_uri` was never validated (CVE-2026-142275,
HIGH 8.1, CWE-601, published 2026-12-02). A remote attacker
lures a logged-in user to a crafted `/mcp/authorize` link,
captures the authorization code the flow returns to the
attacker-controlled redirect URI, and exchanges it at
`/mcp/token` for the victim's session token. The attacker ends
the exchange holding a live session token for the victim's
account — no password, no second factor, no further interaction
beyond the one click. Fixed in commit `a634722` (no release
named in the NVD record); the vulnerable code is
`server/plugin/plg_handler_mcp/handler_auth.go` in
mickael-kerjean/filestash.

Sources: VulnCheck advisory
(https://www.vulncheck.com/advisories/filestash-before-commit-a634722-session-token-theft-via-mcp-oauth-redirect-uri);
NVD CVE-2026-142275; fix commit
(https://github.com/mickael-kerjean/filestash/commit/a6347229a578c7659257b90e2d5f3980d2afdc44).

## Why it's DPoP-shaped

The stolen-session-token replay shape, seventh outing (#5, #7,
#10, #56, #63, #68) — and the first time the theft arrives
through the MCP authorization flow itself, the exact protocol
surface pydpop exists to harden. The mechanism is the one the
series keeps meeting: the session token is a bearer string, and
whoever holds the string is the user. A sender-constrained
session token breaks that equivalence at exactly the point that
matters here: the thief redeems the code from their own machine
and cannot reach the proof key held by the victim's client, so
the stolen string, presented without its proof, is rejected.
The MCP flow was built to let agents act for users; without
sender binding, the same flow hands the agent's credential to
whoever controls the redirect.

## Notes / honesty checks

- The stolen credential is a Filestash session token, not an
  OAuth access token — the angle is sender-bound issuance as the
  shape of the fix, not a pydpop plug. Same boundary as #68.
- The primary fix is `redirect_uri` validation, which is what
  commit `a634722` does; PKCE would also stop the code
  exchange at `/mcp/token`. DPoP does not fix the open
  redirect itself; it makes the session token stolen through
  it unspendable. Both halves are needed: close the door, and
  make the next stolen key useless.
- The attack needs one user interaction (the victim must open
  the crafted `/mcp/authorize` link while logged in) — do not
  present it as a zero-click remote takeover. The attacker is
  otherwise unauthenticated and remote.
- No new issue or report was filed against Filestash for this
  piece: the fix is shipped and the CVE is published. This
  analysis does not disturb anyone.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
