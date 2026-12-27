# One Hundred Forty-Four Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

Platypush, CVE-2026-159153 / GHSA-8722-g7jc-8v8r
(NVD CRITICAL 9.8; advisory HIGH 8.1 with AC:H;
advisory 2026-12-20, CVE in NVD 2026-12-24):
versions through 1.4.1, fixed in 1.4.2. When
`backend.http.resource_dirs` is configured — the
documented way to expose a folder, shown in the
sample config — the unauthenticated
`GET /resources/<path>` route can be walked out of
its base directory with `..%2f` sequences, because
the containment check compares unnormalized paths.
Any file readable by the process is fair game,
including `config.yaml` and `main.db`. The
database stores web session tokens in plaintext,
long-lived; replaying one against `/execute`
reaches `shell.exec` — unauthenticated file read
to remote command execution in two requests.

Sources: GitHub advisory GHSA-8722-g7jc-8v8r
(https://github.com/blacklight/platypush/security/advisories/GHSA-8722-g7jc-8v8r);
NVD record for CVE-2026-159153.

## Why it's DPoP-shaped

The path traversal is the door; the plaintext,
replayable session token is what makes the door
worth opening. This is the stored-string family
from #19 (Kruize credential disclosure) and the
Omnispace remember-me precedent: a database read
anywhere — traversal, backup, SSRF, a stray
snapshot — becomes live sessions everywhere,
because the stored value is the credential itself
rather than a hash or a bound reference. Session
tokens that do not expire turn a one-time read
into permanent access.

Sender-binding breaks the chain at the replay
step: a token that only its holder's key can
present is inert in a leaked database, and the
traversal degrades to config disclosure — bad,
but not shell. Hashing session tokens at rest and
expiring them are the cheaper versions of the
same principle: what you store should not be what
you accept.

The honest boundary: `resource_dirs` is
non-default, the advisory scores attack complexity
high, and Platypush is a niche home-automation
platform — the exposed population is small and
mostly LAN-bound. DPoP does not fix path
traversal, and session tokens are not OAuth
access tokens; the direct fixes are the 1.4.2
upgrade, hashed token storage, and expiry. No
exploitation is reported in the sources checked.

## Notes / honesty checks

- Gating: `resource_dirs` configured; process can
  read `main.db`; a live session token exists.
- Python project, but session-token storage is the
  issue, not OAuth: analysis only, no library pitch.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
