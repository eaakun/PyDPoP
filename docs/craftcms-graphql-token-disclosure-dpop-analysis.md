# Ninety-Six Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

Craft CMS — one of the most widely deployed content
management systems — let an unauthenticated attacker
run arbitrary SQL through its public GraphQL endpoint
and read every table Craft itself can read, including
users' password hashes and GraphQL access tokens.
CVE-2026-149920 (CRITICAL 9.8, NVD published
2026-12-10, GHSA-vr5f-x4ch-vcpx, fixed in 4.18.10 /
5.12.6 / 6.0.0-beta.4): the `relatedTo*` arguments of
the GraphQL API carried an SQL injection, reachable
with no account whenever the public schema is enabled
with read access to at least one section. On MySQL and
MariaDB the attacker could also change data. The
advisory's own remediation is blunt — update
immediately, or disable the public GraphQL schema —
and full technical details are embargoed until
2027-01-04.

The token angle is the quiet half of the impact
statement. The SQL injection is the vulnerability;
the GraphQL access tokens sitting in the database are
the credentials it hands over — bearer strings,
replayable against the API as their owners, no
password cracking required. A database that stores
live tokens is a token store, and this flaw opens the
store.

Sources: NVD CVE-2026-149920
(https://nvd.nist.gov/vuln/detail/CVE-2026-149920);
GitHub advisory GHSA-vr5f-x4ch-vcpx
(https://github.com/craftcms/cms/security/advisories/GHSA-vr5f-x4ch-vcpx).

## Why it's DPoP-shaped

The stored-token replay family — the token is live,
the store is open, and the string is the identity —
closest kin to Kruize #19, where an unauthenticated
endpoint serialized bearer tokens in cleartext, and
dotCMS #77, where an API returned any user's live
token. A sender-constrained GraphQL access token is
unreplayable from a database dump: the exfiltrated
string still needs the holder's proof key, and the
proof key was never in the table the attacker read.
The theft becomes a disclosure of souvenirs instead
of a handover of sessions.

The honest boundary, stated plainly because this one
needs it: DPoP does not fix SQL injection. The
attacker also reads password hashes and every other
table Craft can reach, and on MySQL/MariaDB writes
data — none of that is a token problem, and sender
binding touches none of it. The patch is the fix; the
token angle is containment, not cure. The lesson is
narrower and still worth writing down: a bearer token
that only its holder can present survives even a
total database read.

## Notes / honesty checks

- Gating: no account needed, but the public GraphQL
  schema must be enabled with read access to at least
  one section, and Dev Mode disabled (the production
  recommendation). The advisory is fresh — published
  2026-12-10 — and the technical details are embargoed
  until 2027-01-04, so this piece rests on the NVD
  impact statement and the advisory summary, not on
  a public proof of concept.
- The sibling risk in the same window, CVE-2026-149920's
  password-hash exposure, is recorded as a credential
  problem DPoP does not address.
- Craft CMS is a PHP project; pydpop is a Python
  library with no role in fixing it. Upgrading to
  4.18.10 / 5.12.6 / 6.0.0-beta.4 — or disabling the
  public GraphQL schema — is the fix.
- No new issue or report was filed against Craft CMS
  for this piece: the advisory is published and the
  patch is shipped.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
