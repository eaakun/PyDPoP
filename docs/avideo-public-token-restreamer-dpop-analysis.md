# One Hundred Nine Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

WWBN AVideo's Live plugin accepted a public page token
as authentication for its restreamer and RTMP control
endpoints. CVE-2026-151497 (HIGH 8.8, CWE-306, NVD
published 2026-12-14; GHSA-m85x-4fv7-xcwp; fixed in
29.10.0): `plugin/Live/verifyToken.json.php` checks only
that the presented token decrypts to an array with a
fresh timestamp — it binds no `users_id`, no salt, no
purpose. A plain `getToken(300)` value, rendered into
public pages for anonymous visitors, passes. That token
is the only authentication on the standalone
restreamer endpoint, so an unauthenticated attacker
can lift one from any public page and drive the
restreamer host's ffmpeg to relay attacker HLS to
arbitrary RTMP destinations; the same token passes
RTMP control commands such as `drop_publisher` for any
stream name where a control server is configured. The
advisory is explicit about what is *not* claimed: no
victim stream-key disclosure, no victim data read, no
code execution — relay resource abuse and stream
disruption are the impact, and the severity note
concedes ~6.8 if availability is rated low.

Sources: NVD CVE-2026-151497
(https://nvd.nist.gov/vuln/detail/CVE-2026-151497);
GitHub advisory GHSA-m85x-4fv7-xcwp
(https://github.com/WWBN/AVideo/security/advisories/GHSA-m85x-4fv7-xcwp).

## Why it's DPoP-shaped

A token with no holder binding and no purpose binding
is a bearer string anyone can pick up — here, literally
printed on public pages — and present wherever a
verifier is careless enough to accept it. The advisory's
own suggested fix is the DPoP idea in miniature: an
HMAC-signed token bound to `users_id`, purpose, and
expiry, instead of a decryptable timestamp. Sender-
constraining generalizes that fix: a credential that
only its bound holder can present, for the purpose it
was issued, makes a lifted public string worthless at
every other endpoint. Purpose confusion and holder
confusion are the same missing control viewed from two
sides.

The honest boundary: AVideo is a PHP project and this
token is a page-rendered anti-CSRF-style value, not an
OAuth access token; pydpop has no role in the fix,
which is 29.10.0 and the signed, purpose-bound token
scheme the advisory describes (already used elsewhere
in the same plugin). DPoP would not have saved a
verifier that checks nothing about the presenter —
the binding has to be enforced to matter.

## Notes / honesty checks

- Gating: the Live plugin plus restreamer must be
  configured for the relay leg; the control leg
  additionally needs a control server. The advisory
  was traced in code, not executed end-to-end on a
  live install, and says so.
- The token's 12-hour freshness window is the only
  expiry; the embedded timeout field is ignored by the
  verifier.
- No new issue or report was filed against AVideo for
  this piece: the advisory is published and the patch
  is shipped.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
