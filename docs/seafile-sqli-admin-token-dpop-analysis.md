# One Hundred Two Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

Seafile's Seafevents component contained a SQL injection
in legacy-wiki conversion that let an authenticated user
read arbitrary database values — including administrator
API tokens. CVE-2026-150206 (HIGH 8.7, NVD published
2026-12-11): `create_fileuuidmap_by_uuid()` built SQL
from crafted Markdown filenames, so a user owning a
legacy wiki could upload a file named with a quote and a
subquery, trigger `/api/v2.1/convert-wiki/`, and read
the results back through `/api/v2.1/smart-links/` —
administrator API tokens included, for account takeover.
Affects Seafevents through 13.0.32 and 14.0.0 through
14.0.12; the fix commit is 94a8fe75 (haiwen/seafevents
PR #688).

The filename was the query, the smart-links endpoint was
the readout, and the prize in the table was a bearer
string that authenticates as an administrator to whoever
presents it.

Sources: NVD CVE-2026-150206
(https://nvd.nist.gov/vuln/detail/CVE-2026-150206);
fix PR https://github.com/haiwen/seafevents/pull/688.

## Why it's DPoP-shaped

The stored-token replay family, SQL-injection form —
the same shape as Craft CMS #96: a database read becomes
an account takeover only because the rows contain live,
presentable credentials. A sender-bound administrator
token read out of the database is inert: the attacker
has the string, not the proof key, and the API rejects
presentation without proof of possession. The injection
still leaks data; it stops minting administrators.

The honest boundary, stated plainly: DPoP does not fix
SQL injection, and Seafile API tokens are not RFC 9449
OAuth access tokens. Parameterizing the query is the
fix, and rotating administrator tokens after upgrading
is the cleanup. Sender constraint is what makes the
next database read — through whatever bug — a data
incident instead of an identity incident.

## Notes / honesty checks

- Gating: the attacker must be authenticated and own a
  legacy wiki. Not unauthenticated, and this entry does
  not claim otherwise.
- The NVD record names affected versions through
  13.0.32 / 14.0.12 and a fix commit; it does not name
  a fixed release version, and neither does this entry.
- Seafevents is a Python component, but pydpop has no
  role in fixing it. Upgrading past the affected
  versions and rotating administrator API tokens is
  the fix.
- No new issue or report was filed against Seafile for
  this piece: the fix is already merged upstream.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
