# Sixty-Eight Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

NousResearch's Hermes Agent — "the agent that grows with you",
one of the most widely used open-source AI agent harnesses —
shipped a dashboard whose CORS and WebSocket origin checks trusted
any page on another localhost port (CVE-2026-140425, HIGH 7.3
CVSS 4.0 / 7.0 CVSS 3.1, CWE-1385, published 2026-12-01).
Attacker content on a different local port could read the
dashboard session token from `GET /`, open `/api/ws` with it,
call `shell.exec` to run OS commands, and read files through
`/api/files/download`. Vector
`CVSS:3.1/AV:L/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H` — local attack
vector, high complexity, no privileges, user interaction required
(the victim must visit the attacker page while the dashboard is
running), full confidentiality, integrity, and availability
impact once the token is in hand. Affected: 0.16.0 through before
0.22.7; fixed in 0.22.7 by PR #146636 ("trust only the bound
loopback origin for CORS and WebSockets", merged 2026-11-02,
commit `5e7c2b2`), which pins both checks to the origin the
dashboard itself was bound to.

Sources: VulnCheck advisory
(https://www.vulncheck.com/advisories/hermes-agent-0.16.0-before-0.22.7-session-token-theft-via-dashboard-cors);
NVD CVE-2026-140425; fix PR
(https://github.com/NousResearch/hermes-agent/pull/146636);
release v0.22.7
(https://github.com/NousResearch/hermes-agent/releases/tag/v0.22.7).

## Why it's DPoP-shaped

The stolen-session-token replay shape, previously #5, #7, #10,
#56, and #63 — and its closest kin is Cloud Shell #14, where
the theft also arrived through a cross-origin WebSocket. The
mechanism is the same one the series keeps meeting: the session
token is a bearer string, and any page that can read the string
can spend it. A sender-constrained session token breaks that
equivalence at exactly the point that matters here: the thief is
a different origin (another localhost port) and cannot reach the
proof key held by the legitimate dashboard client, so the stolen
string, presented without its proof, is rejected. Contrast with
the SOCFortress #61728 judgment, where the script ran in the
victim's own origin and could mint proofs with any key the app
could reach — here the origin boundary is what saves the binding,
because the attacker never shares the victim's origin. The
dashboard's own fix — trust only the bound loopback origin — is
the same idea applied to the transport: decide who may speak,
then make the credential unusable to anyone else.

## Notes / honesty checks

- The stolen credential is a dashboard session token, not an
  OAuth access token — the angle is sender-bound issuance as the
  shape of the fix, not a pydpop plug.
- The attack is not remote and not zero-barrier: CVSS marks the
  vector Local, complexity High, and interaction Required. The
  victim must visit attacker content on another localhost port
  while their Hermes dashboard is running. Do not present it as
  a remote unauthenticated takeover — the local-port gating is
  the whole story.
- Retrospective disclosure: the fix shipped in v0.22.7 on
  2026-11-03, nearly a month before the CVE published on
  2026-12-01 (the ng-antd-admin #26 and DreameHome #51 pattern).
  Only deployments still on pre-0.22.7 are exposed; the CVE
  publication, not the fix, is the disclosure event — there is
  no GHSA, and the merged fix PR is a code change, not an
  advisory.
- The patch, when applied, is origin validation — trust only the
  bound loopback origin for CORS and WebSockets. DPoP does not
  fix the missing origin check itself; it makes the token stolen
  through it unspendable. Both halves are needed: close the
  door, and make the next stolen key useless.
- No new issue or report was filed against NousResearch for this
  piece: the fix is shipped and the CVE is published. This
  analysis does not disturb anyone.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
