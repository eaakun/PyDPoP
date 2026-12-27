# Eighty-Nine Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

WatchGuard Fireware OS's Access Portal scoped its
reverse-proxy session cookie to the parent domain rather
than the portal host itself — so any sibling subdomain
could collect it. CVE-2026-88936 (MEDIUM 5.3, published
2026-12-08): an attacker who can observe or control HTTPS
traffic to a sibling subdomain of the portal's parent
domain can obtain an authenticated user's Access Portal
session token, because the cookie is sent to the sibling.
Captured, the cookie replays directly: session hijack
without re-authenticating.

Cookie scope is one of those settings that looks like a
convenience — one cookie, every subdomain — until a
sibling subdomain is less trusted than the portal: a
marketing site, a forgotten test host, a tenant page. The
portal's session credential then travels to infrastructure
that was never part of the portal's trust boundary, in
every request, by design.

Source: NVD CVE-2026-88936
(https://nvd.nist.gov/vuln/detail/CVE-2026-88936);
WatchGuard PSIRT (https://psirt.watchguard.com/CVE-2026-88936).

## Why it's DPoP-shaped

The stolen-session-credential replay family, twelfth
outing — the cookie-scope variant of the shape Open WebUI
documented at #7, where a full browser cookie jar was
forwarded to destination servers. The common thread: the
session credential is a bearer string, and every system
that legitimately or accidentally receives the string
receives the identity. A sender-constrained session
credential breaks that equivalence: a cookie harvested at
a sibling subdomain fails presentation without the
holder's proof key, so the scope mistake leaks a string
instead of a session.

The honest boundary: DPoP does not fix cookie scoping,
and host-only cookies are the correct, simple repair.
Sender binding is the second line for the day a scope, a
redirect, or a log pipeline hands the string to the wrong
reader anyway.

## Notes / honesty checks

- Gating: the attacker must observe or control HTTPS
  traffic to a sibling subdomain of the portal's parent
  domain. That is a real precondition, and the MEDIUM
  score reflects it; this entry is included because
  WatchGuard is a mainstream network vendor and the
  replay is explicit in the advisory, not because the
  attack is unauthenticated.
- The NVD record names no fixed version; check the
  WatchGuard PSIRT advisory for remediation guidance
  before acting on this entry.
- pydpop has no role in fixing Fireware OS. This is
  analysis of the control shape — a session credential
  bound to its holder survives being sent to the wrong
  host — and nothing else.
- No new issue or report was filed against WatchGuard
  for this piece: the CVE is published.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
