# Ninety-Four Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

WCPOS — the WooCommerce point-of-sale plugin — did not
restrict the host of the redirect destination used by
its POS login page, so it sent the logged-in user's API
access tokens to an attacker-controlled site.
CVE-2026-137720 (HIGH 7.5, NVD published 2026-12-10,
WPScan published 2026-12-07, fixed in 1.11.1): an
unauthenticated attacker gets a victim to log in
through a crafted link, and the login flow delivers
the user's tokens to the attacker's host — account
takeover of any user who can open the POS, including
administrators. Affects versions 1.8.0 through 1.11.0.

The tokens are real bearer credentials, not display
strings: WCPOS issues JWT access tokens (via
`firebase/php-jwt`) and refresh tokens for its REST
API, so the string the attacker's server receives is
immediately replayable against the store's API as the
victim. The point of sale is the till — the account
that takes the money is the account that gets taken.

Sources: NVD CVE-2026-137720
(https://nvd.nist.gov/vuln/detail/CVE-2026-137720);
WPScan 14cd96c1-f698-49dd-820e-c72943a40c19
(https://wpscan.com/vulnerability/14cd96c1-f698-49dd-820e-c72943a40c19/).

## Why it's DPoP-shaped

The token-misdelivery family, in its redirect form, and
its twentieth outing — the same week as platformatic/mcp
#92 and Authorizer #90, the third redirect-`uri` that
nobody checked. A sender-constrained access token
changes what the attacker's log file contains: the login
page still hands over a string, but presenting it
requires the victim's proof key, which never travelled
through the crafted link. The refresh token is the
sharper case — it is the long-lived credential in the
leaked set, and binding its redemption to a client key
is exactly where sender constraint pays for itself
longest.

The honest boundary: DPoP does not fix unvalidated
redirects. The fix is the one 1.11.1 ships: restrict
the redirect destination to the site's own host.
Sender binding decides whether the leaked tokens are
credentials or souvenirs; the host check decides
whether they are sent at all.

## Notes / honesty checks

- Gating: the attacker is unauthenticated but needs the
  victim to log in through the crafted link (user
  interaction), and the victim must be able to open the
  POS. This is token theft via misdelivery, not an
  unauthenticated session mint.
- Token type verified against the source: WCPOS's auth
  service issues JWT access tokens and exposes a
  refresh endpoint (`includes/Services/Auth.php`), so
  the disclosed strings are replayable bearer tokens —
  distinguished from static WooCommerce API keys, which
  DPoP would not bind.
- WCPOS is a WordPress/PHP project; pydpop is a Python
  library with no role in fixing it. Upgrading to
  1.11.1 is the fix.
- No new issue or report was filed against WCPOS for
  this piece: the advisory is published and the patch
  is shipped.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
