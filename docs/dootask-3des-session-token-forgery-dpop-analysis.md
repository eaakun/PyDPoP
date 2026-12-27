# Eighty-Two Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

DooTask — a team collaboration and task-management
platform — encrypts its session tokens with a hard-coded
3DES key, deterministically, with no nonce and no MAC. And
a second flaw in the same disclosure hands any ordinary
user the exact inputs needed to compute anyone's token —
including the administrator's (CVE-2026-146610, HIGH 8.1;
CVE-2026-146609, MEDIUM 6.5; both published 2026-12-07).

The forgery first. `User::generateToken` passes the user
ID, email, `encrypt` salt, and validity days to
`Doo::tokenEncode`, which calls into the shipped `doo.so`
binary. The generated token is the 3DES-ECB ciphertext of
a JSON plaintext — `{"userid":1,"email":"admin@dootask.com",
"encrypt":"68f136","expired_at":"2026-12-19 01:58:28"}` —
with no nonce and no message authentication code. The key
is derived from a fixed string embedded in `doo.so`, which
ships inside the official `kuaifan/php` image; the
researchers extracted it from the binary and printed the
derived 24-character key. An attacker who knows a target's
userid, email, encrypt salt, and last login time can
compute the issued token — `expired_at` is just `last_at`
plus the configured token validity, 30 days by default —
and authenticate as that user, including administrators.

Then the leak that supplies those inputs. The work-report
API, `ReportController::store`, accepts a `receive` array
of user IDs, checks only that the IDs exist, and returns
the report model — whose serialization includes the full
related user records, because the `User` model hides only
`updated_at`. An ordinary user submits a weekly report,
names the administrator (userid 1) as a recipient, and the
response returns the administrator's `password` hash,
`encrypt` salt, and `last_at` — the last login time. The
report states it directly: "`password` in the response is
the salted password hash, `encrypt` is the salt, and
`last_at` is the target user's last login time. Section 3
uses the three values to reconstruct the token."

The chain is fully reproduced in the researchers' report
(filed as DooTask issue #316 on 2026-11-19, one of seven
vulnerabilities in the same disclosure): register an
ordinary account, submit a report naming the admin, read
the salt and last login time from the response, extract the
key from the shipped binary, compute the token, log in as
the admin. The affected range is 0.25.39 through 1.11.0.
No fixed version is named in the NVD record as of
2026-12-08.

Sources: NVD CVE-2026-146610
(https://nvd.nist.gov/vuln/detail/CVE-2026-146610); NVD
CVE-2026-146609
(https://nvd.nist.gov/vuln/detail/CVE-2026-146609);
researcher report (https://vul.yulun.ac.cn/20261119/dootask/);
DooTask issue #316
(https://github.com/kuaifan/dootask/issues/316).

## Why it's DPoP-shaped

The forgery family, thirty-first outing — and the
hardcoded-key shape the series has tracked since Kener #20,
nest-admin #21, OpenDeepWiki and ng-antd-admin #26,
NextScan #35, WuKongIM #78, ONLYOFFICE #79, Komodo #80,
and MaxKey #81. When the signing key is fixed and public,
anyone can mint the string, and the string alone opens the
door. A sender-constrained token changes that deal: the
string is not sufficient without the holder's private key,
so a forged string computed from a known key fails
presentation. The honest boundary, as ever: DPoP does not
fix a hard-coded key. The key still has to be replaced —
and the token still has to get a nonce and a MAC. What DPoP
changes is whether the forged string is worth anything
afterwards.

What this one adds to the family is the completeness of the
theft chain. Most forgery entries in this series hand the
attacker a public secret and stop there; the attacker still
has to know whom to impersonate. DooTask's disclosure is a
closed loop: one flaw leaks the victim's salt and last
login time to any ordinary account, and the second flaw
turns those values plus a key from the shipped binary into
the victim's live session token. The token is deterministic
— the same inputs always produce the same string — so there
is no guessing and no brute force; the token is a pure
function of four values, three of which the server hands
out on request and one of which ships in the product. The
attacker never steals a token. The attacker computes it,
from parts the system itself supplied.

The proof-key-hands test passes in the series' usual sense:
the attacker never holds any victim's key — there is no
victim key in this story at all, only a fixed encryption
key in a shipped binary and values the API discloses. A
deployment that issued its session tokens as DPoP-bound
would require the presenter to hold the private key bound
to that token at issuance; the attacker, who computed the
string offline, has no such key.

## Notes / honesty checks

- Gating, stated plainly: the chain requires an ordinary
  user account on the DooTask instance — the report API
  that leaks the salt and last login time is authenticated
  as an ordinary user. An unauthenticated attacker cannot
  start the chain this way. What the chain does not
  require is any privilege, any victim interaction, or any
  guessing: one ordinary account is enough to take the
  administrator.
- DPoP does not fix the hard-coded key, it does not fix the
  deterministic encryption, and it does not fix the report
  API leaking user records. Rotating the key, adding a
  nonce and a MAC, and hiding the sensitive user fields are
  the fixes; the DPoP angle is the second line of defence:
  had the session tokens been sender-bound, the computed
  strings would have been unredeemable without each
  holder's proof key.
- The session token here is a DooTask credential, not an
  OAuth access token — the same session-credential boundary
  the series recorded for OpenAM #45049 and Open OnDemand
  #55171. The shape carries over (a bearer string the
  server accepts as identity); the protocol does not.
  pydpop issues DPoP-bound OAuth tokens; it does not issue
  DooTask session tokens, and this piece claims nothing
  else.
- DooTask is a PHP/Laravel project, not a Python one, and
  this is analysis, not a pitch: pydpop is a Python library
  and has no role in fixing DooTask. Replacing the key and
  the token construction are the fixes. What carries over
  is the control shape — a token bound to its holder's key
  survives the server that accepts a stranger's forgery —
  and that is the only claim this piece makes about DPoP.
- No new issue or report was filed against DooTask for this
  piece: issue #316 and the CVE are published. This
  analysis does not disturb anyone.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
