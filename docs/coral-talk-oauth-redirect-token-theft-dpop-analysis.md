# One Hundred Twenty-One Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

Coral Talk before 10.0.2, disclosed 2026-12-18
(CVE-2026-155638, HIGH 8.6 CVSS v4.0 / 8.1 v3.1,
CWE-601): the OAuth2 state handling validated the
caller-supplied `redirectTo` parameter by rejecting
only values containing `//`. An unauthenticated
attacker sends a victim a crafted
`/api/auth/<provider>?redirectTo=` link; after the
victim signs in with Google, Facebook, or an OIDC
provider as normal, the victim's access token is
sent to an attacker host, enabling account takeover.
Fixed in 10.0.2 (PR #4919).

Sources: NVD CVE-2026-155638
(https://nvd.nist.gov/vuln/detail/CVE-2026-155638);
patch commit 69b47115fafde6909d71c9defc39c2832c610563
and PR #4919 in coralproject/talk.

## Why it's DPoP-shaped

The token-misdelivery family, redirect form — the
third in three days after Waline (#116) and Stump
(#117), which says something about how reliably
"validate the redirect" fails when the validation
is a substring check. The server completes a
legitimate OAuth login and then mails the resulting
bearer string to an address the request named.
Nothing was stolen from storage and no cryptography
failed: delivery is possession, and whoever reads
the token at the attacker host becomes the victim.

Sender-constraining breaks that equation. A token
bound to a proof-of-possession key held by the
legitimate client — the pattern RFC 9449 DPoP
standardizes for OAuth access tokens — would arrive
at the attacker host as a dead string: presenting
it requires signing with the holder's private key,
which never travelled in the redirect. The open
redirect would still be a bug to patch, but it
would stop being an account takeover.

The honest boundary: Coral's token is a commenting
platform's session/access token in a JavaScript
stack, not an OAuth access token issued to a
DPoP-capable client, and no Python library
retrofits it. The fix that matters is upgrading to
10.0.2 and validating redirect targets against an
allowlist rather than a substring. The general
lesson stands: any login flow that hands a bearer
token to a URL it does not fully control is one
crafted link away from mailing the identity to a
stranger.

## Notes / honesty checks

- Gating: the victim must open the crafted link and
  complete sign-in; the CVSS vector reflects the
  passive user interaction required.
- No exploitation is reported in the records checked.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
