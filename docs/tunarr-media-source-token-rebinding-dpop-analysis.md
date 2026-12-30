# One Hundred Sixty-Six Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

CVE-2026-161355, published 2026-12-29, CRITICAL
9.2: Tunarr before 2026.12.1 allowed an
unauthenticated attacker to change a media
source's URI without supplying a new access
token. A `PUT` to `/api/media-sources/:id` could
rebind a Plex, Jellyfin or Emby source to an
attacker-controlled server while keeping the
stored access token — so the next time Tunarr
talked to "the media server", it handed the
victim's stored token to the attacker. Fixed in
2026.12.1.

Sources: NVD record for CVE-2026-161355; Tunarr
fix commit 5abe0e6c and release v2026.12.1.

## Why it's DPoP-shaped

This is token misdelivery by rebinding: the
credential stayed put, the destination moved.
The stored token was minted for one recipient —
the owner's media server — and nothing in the
system noticed when the recipient changed,
because a bearer token carries no notion of who
it may be presented to. Whoever controls the
endpoint the string is sent to becomes its new
holder, and from there it replays against the
real Plex/Jellyfin/Emby server as the owner.

The honest boundary: the primary failures are
unauthenticated configuration change and
credential retention across a destination change
— rebind the URI, and the stored secret must be
dropped or re-entered; that is the 2026.12.1
fix, and no token format substitutes for it.
Sender-constraining changes the second half of
the attack: a token bound to a holder key held
by Tunarr, presented with a proof naming the
intended recipient, is worthless when captured
at the attacker's server — it cannot be replayed
from anywhere else. Recipient binding on the way
out, presenter binding on the way in; this
incident had neither, so one unauthenticated
`PUT` converted a stored credential into a
delivered one. No exploitation is reported in
the sources checked.

## Notes / honesty checks

- The token captured is the media-server access
  token, not a Tunarr session; blast radius is
  the linked Plex/Jellyfin/Emby account.
- Unauthenticated reachability of the API is the
  gating condition.
- Analysis only, no library pitch.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
