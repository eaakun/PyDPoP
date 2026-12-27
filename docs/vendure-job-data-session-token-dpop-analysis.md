# Eighty-Eight Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

Vendure — the open-source headless commerce framework —
persisted administrators' live session tokens into job
records, and then served those records back through the
Admin API. CVE-2026-144487 (HIGH 8.6, published
2026-12-08, GHSA-32jm-mf7r-7qw5): `RequestContext.serialize()`
copied the full session, including the session token used
for bearer authentication, plus a shallow clone of the
Express request with its authorization and cookie headers,
into the serialized context that the default job queue
stores verbatim in job data. Any administrator holding the
`ReadSettings` or `ReadSystem` permission could read a
more privileged administrator's session token from job
data and reuse it to impersonate them.

The advisory is unusually candid about the fix being
incomplete. Version 3.7.3 stops the Admin API returning
the token, but the token is still written into job data on
disk; removing it from serialization waits for the next
minor release. Operators are told to purge historical job
data and invalidate existing administrator sessions,
because tokens already exposed remain valid until they
expire — and with a long default `sessionDuration`, that
can be a long time.

Sources: NVD CVE-2026-144487
(https://nvd.nist.gov/vuln/detail/CVE-2026-144487);
GitHub advisory GHSA-32jm-mf7r-7qw5
(https://github.com/vendurehq/vendure/security/advisories/GHSA-32jm-mf7r-7qw5).

## Why it's DPoP-shaped

The stored-token replay family: a bearer string at rest,
in a place readers were never meant to reach, replayable
by whoever reads it. This series has documented the shape
from database dumps (#63160) and unauthenticated config
APIs (Kruize CVE-2026-110975); Vendure's variant is a
serialization boundary — the session object was copied
wholesale because copying the whole object was easier
than choosing fields. A sender-constrained session token
makes the stored string inert: the lower-privileged
administrator who reads it still cannot present it
without the victim administrator's proof key, and the
historical job records the advisory tells operators to
purge would contain strings that were never worth
anything to a reader.

The honest boundary: DPoP does not fix over-broad
serialization, and the authorization and cookie headers
copied alongside the token are their own exposure. The
fix is field-level serialization plus the purge and
session invalidation the advisory prescribes. Sender
binding decides whether the at-rest copy is a credential
or a souvenir.

## Notes / honesty checks

- Gating: the reader must be an authenticated
  administrator with `ReadSettings` or `ReadSystem`, in a
  deployment with multiple administrators of differing
  privilege. This is an insider escalation, not an
  unauthenticated theft, and the entry does not claim
  otherwise.
- Distinguished from the static-credential disclosures the
  series filters (MISP CVE-2026-147294 in this same
  window, where the exposed value is a static external
  authentication key in logs): Vendure exposes the live
  session token itself, through an API, in a form the
  advisory explicitly says can be reused to impersonate.
  That is the bearer-token class.
- Vendure is a TypeScript project; pydpop is a Python
  library with no role in fixing it. Upgrading to 3.7.3,
  purging job data, and invalidating sessions is the fix.
- No new issue or report was filed against Vendure for
  this piece: the advisory is published and the patch is
  shipped.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
