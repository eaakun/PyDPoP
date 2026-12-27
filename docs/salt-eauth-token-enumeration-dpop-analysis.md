# Seventy-Four Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

Salt — the configuration-management and remote-execution
platform that runs infrastructure for a large share of the
industry — stores its API authentication tokens in the open
(CVE-2026-47798, HIGH 8.8, published 2026-12-03). The eauth
token directory on the Salt master was created world-listable
(mode 0755), and each token file is named with the bearer
token value itself. Any local user on the master can list the
directory, read every live eauth token off the filenames, and
present one to the Salt API with the permissions of the
token's original owner — including an administrator's.

There is no theft technique to describe, because there is no
barrier to defeat. The token is the filename. A local account
needs no privilege escalation, no process-memory read, no
timing trick: `ls` on one directory returns the keys to the
kingdom, and the Salt API accepts the string as the identity.
The advisory's own impact line is blunt — "any local user on
the Salt master can enumerate valid eauth tokens and use them
to authenticate to the Salt API with the permissions of the
token's original owner" — and the CVSS vector agrees the
scope changes (S:C): a low-privilege local account walks away
with another principal's authority.

The same advisory carries a sibling flaw in the same token
store (CVE-2026-47805, HIGH 8.8, published 2026-12-03). The
`cache` runner functions (`store`, `fetch`, `list`, `flush`)
accepted caller-supplied `bank` and `cachedir` parameters
with no path validation, so an authenticated eauth user with
any `cache.*` permission could read or forge eauth token data
and delete arbitrary directories as the master process. Where
#47798 is theft — take a token that is lying in the open —
#47805 is forgery: write token data for a principal you are
not, and the master will honour it.

Both are fixed in Salt 3006.31, 3007.18, and 3008.6 (advisory
release 2026-DEC-01, covering 22 CVEs). The token directory
is now created with mode 0700, the `tokens` bank is blocked
from the `cache` runner by default, and `bank`/`cachedir`
are validated against the configured cache directory. The
advisory credits Barney Sowood for #47798 and Stepan Fedorov
for #47805.

Sources: Salt Project security advisory release 2026-DEC-01
(https://saltproject.io/blog/advisory-3006-31-3007-18-3008-6);
NVD CVE-2026-47798
(https://nvd.nist.gov/vuln/detail/CVE-2026-47798) and
CVE-2026-47805
(https://nvd.nist.gov/vuln/detail/CVE-2026-47805).

## Why it's DPoP-shaped

The stored-token replay family, in its purest form — the
token is not intercepted in transit, guessed, or phished;
it is *stored* as a bare string by the issuer itself, in a
place the wrong principal can read. Omnispace #63160 was the
same shape (a remember-me token stored verbatim server-side,
replayable from a database or backup dump), and Kruize
#110975 the same again (datasource configs serialised with
bearer tokens in cleartext to any network client). Salt is
the cleanest specimen yet because the storage *is* the
exposure: the filename is the credential, and the directory
was world-listable by construction, not by misconfiguration.

A DPoP-bound token is inert in exactly this position. The
string an attacker lifts from the directory names a token
whose use requires a proof signed by the holder's private
key — a key that never lived in the token directory, and
that no local user can enumerate with `ls`. The theft still
happens, and then nothing happens: the API rejects the
presentation because the presenter cannot prove possession.
That is the whole point of sender binding — it is the control
that holds when the code around the token fails, and here the
code around the token failed in the most literal way possible,
by writing the secret into the filesystem's public index.

The sibling is the forgery family's twenty-fifth outing.
#47805 lets an authenticated user write token data for
another principal; a token whose redemption requires a proof
of possession cannot be redeemed by its forger either,
because forging the string does not forge the key. The
family runs from Hitachi #8 through Kafka #110985 and HCL
#66; every member shares the same moral, that a bearer
string is an identity only while nobody writes it down
where it can be read or rewritten.

## Notes / honesty checks

- Salt eauth tokens are Salt's own scheme, presented as an
  `X-Auth-Token` header to the Salt API — not OAuth access
  tokens, and not DPoP-issuable as they stand. The claim in
  this piece is about the control shape, not the protocol:
  a token bound to its holder's key survives issuer-side
  storage failures in any system, and Salt's issuer-side
  storage failure is what these two CVEs are. Upgrading to
  3006.31 / 3007.18 / 3008.6 is the fix; DPoP is the reason
  the next storage failure would not matter.
- Gating, stated plainly: #47798 requires a local user
  account on the Salt master (AV:L, PR:L) — a real privilege
  boundary, and the reason the score is 8.8 rather than 10.
  But "local user" means *any* local account, not root and
  not a Salt administrator; on a shared master, or a master
  whose host is shared with other services, that boundary is
  thin. #47805 requires an authenticated eauth user with a
  `cache.*` permission — again a real boundary, and again one
  that ordinary operator accounts routinely hold.
- The distinction from the filtered konflux-ci #114217 matters
  and is recorded: there, the stored strings were static
  third-party GitHub tokens left in plaintext by CI scripts —
  a hygiene failure over credentials the affected system did
  not issue. Here the tokens are issued by Salt itself, and
  the storage flaw is the issuer's own directory mode and
  runner validation. The issuer can fix the storage (it did)
  and could bind the token (it has not); that is why this is
  a series entry and konflux was not.
- The rest of the 22-CVE advisory batch is not part of this
  piece. The CherryPy CORS flaw (#47810, HIGH 8.8) is a
  cross-origin session-riding class, not a token-theft class;
  the event-stream authorisation flaw (#41865), the
  `auth.del_token` path traversal (#47824), the SSDP master
  discovery flaw (#47815), and the remaining items are
  authorisation, path-traversal, SSRF, and code-execution
  classes with no bearer-token theft or replay angle. They
  were triaged and filtered under the standing classes.
- Salt is not a Python-library story and this is analysis,
  not a pitch: pydpop is a Python library and has no role in
  fixing Salt. Upgrading to 3006.31 / 3007.18 / 3008.6 is the
  fix. What carries over is the control shape — a token bound
  to its holder's key survives every store that leaks the
  string — and that is the only claim this piece makes about
  DPoP.
- No new issue or report was filed against Salt for this
  piece: the advisory is published and the fix has shipped.
  This analysis does not disturb anyone.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
