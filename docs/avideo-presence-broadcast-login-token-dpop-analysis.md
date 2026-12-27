# One Hundred Twenty-Nine Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

WWBN AVideo up to 29.10.0 (fixed in 29.11.0),
GHSA-8372-493j-w5px published 2026-12-03,
CVE-2026-156045 published to NVD 2026-12-20
(HIGH 7.6 CVSS v4.0 / MEDIUM 6.8 v3.1, CWE-200 /
CWE-598): the YPTSocket presence broadcast handed
every anonymous client the full page URL of every
logged-in user — including, for app/webview sessions,
the login credential embedded in that URL.

Every AVideo page footer opens a YPTSocket connection,
and the socket token records the page's full URL
(`selfURI`, query string included). The Node socket
server attaches a `users_id_online` list — user id,
display name, `selfURI`, page title — to every
`MSG_BATCH` it sends to every client. Anonymous
visitors receive socket tokens by design, so anyone
can open a socket and read which URL each logged-in
user has open right now. The richer per-connection
list is admin-only; the same `selfURI` still reached
everyone through the presence list.

The worst case is the pages AVideo serves to its
mobile/TV apps and Meet, which sign the user in from
`?user=<name>&pass=<_user_hash_>` — a credential
`objects/login.json.php` hands to the apps for exactly
this use, valid for 7 days. When a user opens such a
page, the credential is part of `selfURI`, so every
anonymous socket client receives it within seconds.
The attacker replays it at `objects/login.json.php`
and is logged in as the victim, administrators
included. This is AVideo's second appearance in the
series; #109 was a Live-plugin token accepted where
it should not have been.

Sources: GitHub Security Advisory GHSA-8372-493j-w5px
(https://github.com/WWBN/AVideo/security/advisories/GHSA-8372-493j-w5px);
NVD CVE-2026-156045
(https://nvd.nist.gov/vuln/detail/CVE-2026-156045).

## Why it's DPoP-shaped

Two compounding choices, both familiar: a credential
placed in a URL query string (where URLs get logged,
shared, and — here — broadcast), and a presence
feature that treated the full URL as harmless
metadata. The `_user_hash_` is a bearer credential in
everything but name: whoever presents the string is
the user, for 7 days, from anywhere. Broadcasting it
to anonymous clients is not a subtle leak; it is the
token-theft family with the theft automated by the
server itself, on a timer, to everyone listening.

Sender-constraining is the structural answer to this
shape: a session credential bound to a holder key —
presented with a proof, not as a string in a URL —
cannot be harvested from a presence list, a log line,
or a shared link, because the string alone proves
nothing. The honest boundary: `_user_hash_` is a
password-equivalent login credential for native apps,
not an OAuth access token, and no DPoP deployment
fixes a server that broadcasts URLs; the patch (strip
credentials from `selfURI`, scope the presence list)
is the remedy, and credentials should never ride in
query strings in the first place (CWE-598). What
transfers is the recurring economics: as long as the
string is the identity, every place the string
appears — logs, URLs, presence broadcasts — is an
identity leak waiting for a listener.

## Notes / honesty checks

- Gating: the credential leak needs a logged-in user
  on an app/webview/Meet page whose URL carries
  `_user_hash_`; the URL/presence disclosure itself
  affects all logged-in users on the default YPTSocket
  server. Legacy PHP socket servers contain the same
  field by code review, not run.
- No exploitation is reported in the advisory checked;
  disclosure lag is noted honestly — GHSA 2026-12-03,
  NVD 2026-12-20.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
