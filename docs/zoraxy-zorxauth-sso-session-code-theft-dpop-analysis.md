# Seventy Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

Zoraxy — the open-source reverse proxy and load balancer
(5,602 stars) — shipped a ZorxAuth SSO gateway whose
`handleAuthPage` handler took a `redirect` parameter without
validating it (CVE-2026-142296, HIGH 8.1 CVSS 3.1 / 8.6
CVSS 4.0, CWE-601, published 2026-12-02). An unauthenticated
attacker lures a logged-in user to a gateway link that
redirects to an attacker-controlled host; the victim's
one-time session code leaks in the redirect, and the attacker
redeems the leaked `session_id` code at a protected host to
hijack the victim's session outright. Vector
`CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N` — network
reachable, low complexity, no privileges, one click from a
logged-in victim. No fixed version is named in the NVD
record, and no patched release has shipped as of this check:
the latest Zoraxy release is still v3.3.5 (2026-11-13). (A
secondary aggregator lists 3.3.6 as the fix; no such release
exists — do not cite it.)

Sources: VulnCheck advisory
(https://www.vulncheck.com/advisories/zoraxy-through-3.3.5-session-takeover-via-zorxauth-sso-gateway-redirect);
NVD CVE-2026-142296; vulnerable code
(https://github.com/tobychui/zoraxy/blob/v3.3.5/src/mod/auth/sso/zorxauth/gateway.go#L203-L266).

## Why it's DPoP-shaped

The stolen-session-credential replay shape, eighth outing
(#5, #7, #10, #56, #63, #68, #69) — and the pair to #69,
published the same day, same flaw class, same prize: an open
redirect in an SSO/OAuth gateway that hands a live session
credential to whoever controls the redirect target. The
distinction from the filtered Umbraco #117553 matters and is
worth stating plainly: Umbraco leaked an OAuth authorization
code, and DPoP binds access tokens, not codes — that is
PKCE's job. What leaks here is not a code for later exchange
but the session credential itself: a one-time `session_id`
code redeemed directly at a protected host for the victim's
session. A bearer credential whose only defense is that
nobody else can present it is exactly what sender binding
is for — the stolen code, presented from the attacker's host
without the victim's proof key, does not redeem.

## Notes / honesty checks

- The stolen credential is a Zoraxy session code, not an
  OAuth access token — the angle is sender-bound issuance as
  the shape of the fix, not a pydpop plug. Same boundary as
  #68 and #69.
- The primary fix is redirect validation in the gateway
  handler. DPoP does not fix the open redirect itself; it
  makes the session code stolen through it unredeemable.
- The code is one-time, so the theft is a race: the attacker
  must redeem it before the victim's own session flow does.
  That narrows the window but does not close it — the
  attacker controls the redirect target and redeems
  immediately.
- The attack needs one user interaction (the victim must open
  the crafted gateway link while logged in). The attacker is
  otherwise unauthenticated and remote.
- No new issue or report was filed against Zoraxy for this
  piece: the CVE is published and the vendor's code is public.
  This analysis does not disturb anyone.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
