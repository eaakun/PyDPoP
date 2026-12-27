# One Hundred Sixteen Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

Waline (`@waline/vercel` before 1.43.7), disclosed
2026-12-17 (CVE-2026-154829, HIGH 8.6,
GHSA-6g53-h3wf-jm7j): the OAuth callback handler at
`GET /api/oauth` took a `redirect` parameter from the
request and appended the user's freshly issued
authentication JWT to it as a `?token=` query
parameter, with no allowlist, no same-origin check,
and no validation anywhere in the controller or logic
layer. The CSRF referrer check explicitly exempted
`/api/oauth` when a `code` parameter was present,
disabling the one protection that might have caught
the crafted flow.

So an unauthenticated attacker crafts a Waline OAuth
login link whose `redirect` points at an
attacker-controlled server. The victim signs in with
their provider as normal — and the browser is then
sent to the attacker's server carrying the victim's
JWT in the URL, where it lands in access logs. The
attacker replays it as `Authorization: Bearer` and
takes over the account, administrator accounts
included. Fixed in 1.43.7.

Sources: NVD CVE-2026-154829
(https://nvd.nist.gov/vuln/detail/CVE-2026-154829);
GitHub advisory GHSA-6g53-h3wf-jm7j
(https://github.com/walinejs/waline/security/advisories/GHSA-6g53-h3wf-jm7j).

## Why it's DPoP-shaped

This is the token-misdelivery family in its purest
redirect form: the server itself mails the bearer
string to whoever the request names. Nothing was
stolen from storage and no cryptography failed — the
token was *delivered*, and because a bearer token is
a string, delivery is possession. Whoever reads the
URL — the attacker, their log pipeline, any
intermediary that records query strings — becomes
the victim.

Sender-constraining is the control that breaks that
equation. A token bound to a proof-of-possession key
held by the legitimate client — the pattern RFC 9449
DPoP standardizes for OAuth access tokens — would
arrive at the attacker's server as a dead string:
presenting it requires signing with the holder's
private key, which never travelled in the redirect.
The open redirect would still be a bug to patch, but
it would stop being an account takeover.

The honest boundary: Waline's JWT is a comment-system
session token, not an OAuth access token issued to a
DPoP-capable client, and Waline is a JavaScript
stack — no Python library retrofits it. The fix that
matters is upgrading to 1.43.7 and validating the
redirect target. The general lesson stands: any flow
that puts a bearer string in a URL it does not fully
control is one parameter away from mailing the
identity to a stranger.

## Notes / honesty checks

- Gating: the victim must open the crafted link and
  complete OAuth sign-in; the CVSS vector reflects
  the passive user interaction required.
- No exploitation is reported in the records checked.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
