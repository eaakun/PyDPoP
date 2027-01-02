# One Hundred Seventy-Seven Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

`php-http/message` is the PSR-7 message
implementation under the HTTPlug client
ecosystem; its `Cookie::matchDomain()`
decides which cookies a client sends to
which host, and `php-http/client-common`'s
`CookiePlugin` uses it to select cookies
from a jar. The match was a regular
expression, `/\b<cookie domain>$/i` —
anchored at the end, but with `\b`, a
word boundary, where RFC 6265 section
5.1.3 requires a dot. A hyphen is a word
boundary. So a cookie set for
`example.com` also matched the unrelated
host `attacker-example.com`, and an
application that could be induced to
request an attacker-controlled host
ending in `-<victim domain>` — through a
user-supplied URL or a redirect — would
attach the victim domain's cookies,
session cookies included, to that
request. The advisory is
GHSA-3586-q26c-8wh6 (published
2026-12-28, medium, CVSS v3.1 5.9);
CVE-2026-163755 reached NVD on
2027-01-01 scored HIGH 8.2 under CVSS
v4.0. The GHSA lists versions up to
1.16.2 as vulnerable and 1.16.3 as
patched; the NVD record names versions
before 1.17.0.

Sources: the php-http/message advisory
GHSA-3586-q26c-8wh6 and the NVD record
for CVE-2026-163755.

## Why it's DPoP-shaped

This is the recipient-binding failure in
its smallest form: one character class
stood between a session cookie and the
wrong host, and the cookie, once
delivered, is a bearer string the
receiving host can replay against the
real domain as the session's owner. It
is the same misdelivery family as the
axios subdomain redirect (#73) and the
YurunHttp cookie handling (#107) — the
client, not the network, hands the
credential to the wrong party, and
nothing about the credential itself
objects. A sender-constrained session
credential would: captured at
`attacker-example.com`, it would not
redeem at `example.com` without the
holder's proof, so a domain-matching
slip would leak a string instead of a
session.

The honest boundary: DPoP does not fix
cookie domain matching, and most session
cookies are not DPoP-bound tokens; the
fix is the corrected match in the
patched release, and applications should
upgrade. Exploitation also needs the
application to request the attacker's
host with the same cookie jar — a
user-supplied URL, a redirect, or similar
inducement — and no exploitation is
reported in the sources checked.

## Notes / honesty checks

- Severity and fixed-version figures
  differ between the GHSA (medium, 5.9,
  patched 1.16.3) and NVD (HIGH 8.2 v4.0,
  before 1.17.0); both are recorded
  rather than reconciled.
- The GHSA predates the NVD record by
  four days; this entry follows the CVE
  publication.
- Analysis only, no library pitch.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
