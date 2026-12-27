# Seventy-Seven Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

dotCMS — the open-source Java headless CMS — let an
authenticated back-end user read any other user's working API
token and then act with that account's full rights
(CVE-2026-126098, HIGH 8.7, published 2026-12-04).

The flaw was a missing authorization check on a single REST
endpoint: `GET /api/v1/apitoken/{tokenId}/jwt`. In dotCMS
through 26.10.29-01, and in the 25.07 LTS line, any
authenticated back-end user with access to the Users tool could
call it and retrieve the working token of any other user —
including administrators and integration accounts. No
administrator role was required. The returned JWT was live:
present it, and the server treats you as the token's owner,
with everything that account can do.

The fix shipped in 26.11.02-01, and it is structural rather
than a patch on the check: the endpoint has been removed
entirely, a token is shown only once — in the response that
creates it — and administrators and user managers can still
list and revoke other users' tokens but can no longer read
them. The vendor's own advisory (SI-158) is the source for
the affected and fixed versions.

Sources: NVD CVE-2026-126098
(https://nvd.nist.gov/vuln/detail/CVE-2026-126098); dotCMS
known-security-issues SI-158
(https://dev.dotcms.com/docs/manage/access-and-security/security-and-privacy/known-security-issues?issueNumber=SI-158).

## Why it's DPoP-shaped

The stored-token replay family — the same shape as Kruize
#19, where an unauthenticated API serialized bearer tokens in
cleartext, and GitLab #56, where a maintainer obtained another
user's session cookie through the dependency proxy. The token
is a live, working JWT sitting behind one missing permission
check; the attacker does not forge anything, does not break
any cryptography, and does not need to be an administrator.
They ask for someone else's token, the server hands it over,
and from then on the string is the identity.

The proof-key-hands test passes cleanly: the token was issued
to the victim, and the attacker never holds the victim's proof
key. A DPoP-bound token in the attacker's hands is inert — the
theft still happens, and then nothing happens. That is the
whole point of sender binding: it is the control that holds
when the code around the token fails, and here the code that
failed is the server's own authorization on its own token
endpoint. The missing check is the bug; the bearer string is
the blast radius. DPoP does not fix the check. It makes the
string that leaks through it worthless.

Note the distance from the near-miss the same batch produced:
dotCMS's WebDAV endpoint (CVE-2026-132095, MEDIUM 5.3) accepts
any valid JWT — including a browser login token — as a Basic
password, turning a leaked login token into a long-lived
WebDAV credential. That one was filtered: it presupposes a
token already stolen, and its fix is token-type validation, not
sender binding. This one is the theft itself — the endpoint
whose job is to hand out other people's tokens — and that is
why it is in the series and the WebDAV item is not.

## Notes / honesty checks

- Gating, stated plainly: the attacker must already hold an
  authenticated back-end account with access to the Users tool.
  This is an insider position, not an unauthenticated remote
  exploit — the same caveat the series recorded for Kaneo
  #125329, which was filtered because the disclosed objects
  were static third-party credentials. The distinction here is
  the object: a live dotCMS-issued JWT, replayable as its owner
  with no further step, and the scope: any user in the system,
  including administrators and integration accounts. An
  insider who can become any administrator is not a small
  privilege-escalation story.
- DPoP does not fix the missing authorization check — upgrading
  to 26.11.02-01 (or the 25.07 LTS fix line) and letting the
  endpoint stay removed is the fix. The DPoP angle is the
  second line of defence: had the tokens been sender-bound,
  the disclosed strings would have been unredeemable without
  each victim's proof key, and the missing check would have
  leaked strings instead of identities.
- The sibling dotCMS items published the same day were all
  filtered in the same sweep and are recorded in the watch log:
  the WebDAV token-type confusion (CVE-2026-132095, above),
  the remember-me logout gap (CVE-2026-120772, revocation
  semantics), the starter-export encryption key
  (CVE-2026-126115, static-secret disclosure), the log-file
  credential pair (CVE-2026-115978 / CVE-2026-115979,
  log hygiene), and the authorization / SQLi / timing batch
  (CVE-2026-120093, CVE-2026-120096, CVE-2026-120098,
  CVE-2026-115980, CVE-2026-120109, CVE-2026-126107,
  CVE-2026-132104, CVE-2026-132116). None of them is a
  token-theft or token-replay class; this endpoint was the
  only one that was.
- dotCMS is a Java project, not a Python one, and this is
  analysis, not a pitch: pydpop is a Python library and has no
  role in fixing dotCMS. Upgrading to 26.11.02-01 is the fix.
  What carries over is the control shape — a token bound to
  its holder's key survives the server that hands it to the
  wrong person — and that is the only claim this piece makes
  about DPoP.
- No new issue or report was filed against dotCMS for this
  piece: the advisory is published and the fix has shipped.
  This analysis does not disturb anyone.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
