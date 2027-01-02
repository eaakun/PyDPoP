# One Hundred Seventy-Eight Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

Needle is a long-lived Node.js HTTP
client. Its December 2026 advisory batch
(GHSA-6h6v-wwpx-f4wr, published
2026-12-24, high severity) bundled
denial-of-service flaws and multipart
field injection with two credential
exposures. First, credentials embedded
in a request URL were written into the
caller's own `options` object by
`Needle.prototype.setup()` — so an
application that reused that options
object for a later request, to a
different host, sent a Basic
`Authorization` header carrying
credentials intended for the earlier
host. Whoever controlled the second host
received them. Second, with
`auth: 'digest'` configured, Needle
answered a `Basic` challenge anyway,
sending the password unhashed to a server
that asked for the weaker scheme.
CVE-2026-163746 (the options-reuse
exposure, HIGH 8.2 CVSS v4.0) reached
NVD on 2027-01-01, naming versions
before 2.9.2 and 3.5.2. The advisory
itself warns that some of the batch's
fixes were incomplete and directs users
to 3.5.3 or 4.0.1, with later advisories
to check.

Sources: the tomas/needle advisory
GHSA-6h6v-wwpx-f4wr and the NVD record
for CVE-2026-163746.

## Why it's DPoP-shaped

Both flaws are credential-binding
failures at the client. In the first,
the credential's intended recipient was
recorded nowhere durable — it leaked
into a reusable options object and
traveled to whichever host came next,
the same misdelivery shape as the
redirect and cookie cases elsewhere in
this series (#73, #107, #177), except
the carrier here is the caller's own
state rather than a redirect or a domain
regex. In the second, the client let the
server choose a weaker presentation of
the same secret, downgrading a hashed
challenge-response into the raw password.
A sender-constrained credential resists
both: captured at the wrong host it does
not redeem at the right one, and there
is no weaker scheme for a server to ask
for — presentation requires the proof
key, not a copyable string.

The honest boundary: Basic credentials
are static passwords, not DPoP-issuable
tokens, and sender-constraining does
not apply to them directly; the angle is
the binding discipline, and the actual
fixes are Needle's — upgrade past the
incomplete batch fixes to 3.5.3 or 4.0.1
(or 2.9.2 on the 2.x line), do not reuse
options objects across hosts with
embedded credentials, and rotate any
password that may have been sent to an
unintended host or downgraded to Basic.
Exploitation requires the reused-options
pattern or a server issuing a Basic
challenge; no exploitation is reported
in the sources checked.

## Notes / honesty checks

- The credential flaws are one part of a
  larger advisory batch; the DoS and
  multipart issues are out of scope here.
- The GHSA predates the NVD record by
  eight days; this entry follows the CVE
  publication.
- Analysis only, no library pitch.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
