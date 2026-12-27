# Ninety-Seven Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

Grav — the flat-file CMS — named the temporary folder
for a form's pending file uploads after the visitor's
raw PHP session id, and the Form plugin wrote that path
into the saved form entry. CVE-2026-149469 (HIGH, NVD
published 2026-12-10, GHSA-535p-q4f5-hc5c, fixed in
2.2.35): a publisher — anyone with page edit rights —
creates a form with a file field and a save action, and
when a signed-in visitor uploads a file through it, the
entry records the folder path, which is the visitor's
session id in plain text. The publisher reads the
saved entry over HTTP, takes the session id, replays
it as a cookie, and is the victim — a super admin
included, and the site with them. Affects Grav 2.0.0
through before 2.2.35.

The session id was never meant to be content. It
became content the moment the upload path was built
from it and the entry was saved where an editor could
read it — a credential filed as paperwork, in a drawer
the attacker already had the key to.

Sources: NVD CVE-2026-149469
(https://nvd.nist.gov/vuln/detail/CVE-2026-149469);
GitHub advisory GHSA-535p-q4f5-hc5c
(https://github.com/getgrav/grav/security/advisories/GHSA-535p-q4f5-hc5c).

## Why it's DPoP-shaped

The stolen-session-credential replay family, thirteenth
outing — after WatchGuard #89's cookie-scope variant:
a live session credential, disclosed through an
ordinary feature, replayed by whoever read it. A
sender-bound session credential is inert
post-exfiltration: the string in the saved entry still
needs the holder's proof key, and the proof key never
sat in the upload path. The disclosure stays a
disclosure; the takeover never happens.

The honest boundary: a PHP session id is not an RFC
9449 OAuth access token, and DPoP as written binds
access tokens, not session cookies — the angle here is
the proof-of-possession pattern, the same one
OpenAM #25 leaned on for a session token posted to an
attacker URL. The fix is the one 2.2.35 ships: stop
naming upload folders after live session ids, and
stop writing credential material into saved entries.

## Notes / honesty checks

- Gating: the attacker needs publisher (page edit)
  rights, and a signed-in victim — super admin
  included — must upload a file through the attacker's
  form. Insider-adjacent theft, not unauthenticated,
  and the entry does not claim otherwise.
- Retrospective CVE publication: the advisory
  published 2026-11-25; the CVE record only published
  2026-12-10. Only pre-2.2.35 deployments are still
  exposed.
- Grav is a PHP project; pydpop is a Python library
  with no role in fixing it. Upgrading to 2.2.35 is
  the fix.
- No new issue or report was filed against Grav for
  this piece: the advisory is published and the patch
  is shipped.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
