# One Hundred Forty-Seven Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

Quarkus MCP extension, CVE-2026-157950,
published 2026-12-24 (HIGH 8.8): the Model
Context Protocol server implementation in the
Quarkus MCP extension gives transient
notification connections predictable sequential
identifiers and does not validate ownership of
those connections. An authenticated attacker
can guess another user's notification connection
identifier and intercept, modify, or terminate
that user's notification stream. No fixed
version is named in the record checked; Red Hat
tracks it as Bugzilla 2605087.

Sources: NVD record for CVE-2026-157950;
Red Hat CVE page
(https://access.redhat.com/security/cve/CVE-2026-157950);
Bugzilla 2605087
(https://bugzilla.redhat.com/show_bug.cgi?id=2605087).

## Why it's DPoP-shaped

An MCP notification stream is a session: it
carries server-initiated messages — progress,
logging, elicitation, sampling requests — for
one authenticated principal's work. Here the
only thing standing between an attacker and
another principal's stream was a sequential
integer. The connection identifier was treated
as a capability: present the string, own the
stream. That is the bearer-token failure mode
recreated inside the MCP transport, below the
OAuth layer that was supposed to establish who
the session belongs to.

The control this series keeps pointing at is
binding: a session, stream, or token should be
usable only by the principal it was issued to,
proven rather than asserted. For MCP servers
that means checking stream ownership against
the authenticated subject on every operation,
and — where access tokens are sender-constrained
— tying the stream to the same key the token is
bound to, so a guessed identifier presented
under a different identity, or with no proof,
is inert. Unguessable identifiers raise the
cost; ownership binding removes the class.

The honest boundary: the fix is ownership
validation (and unpredictable identifiers) in
the Quarkus extension; DPoP does not patch a
missing authorization check, and an attacker
with their own valid token is exactly who this
flaw empowers. What sender-constraining changes
is whether a hijacked stream identifier alone —
without the victim's key — can be exercised
from the attacker's context. No exploitation is
reported in the sources checked.

## Notes / honesty checks

- Gating: attacker must be authenticated to the
  MCP server; impact is on other users'
  notification streams, not directly on tool
  execution.
- Java project: analysis only, no library
  pitch. The pattern, not the stack, is the
  point — MCP session binding is where this
  class will recur.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
