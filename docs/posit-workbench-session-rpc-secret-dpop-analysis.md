# One Hundred Thirty-Nine Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

Posit Workbench, CVE-2026-152292, published
2026-12-22 (HIGH 8.7, CVSS 4.0, CWE-522): before
2026.12, with launcher sessions enabled, remote
authenticated users could read the server-wide
session RPC secret from their own Jupyter, VS Code
or Positron session, or from their homepage
process. That shared secret lets internal components
call Workbench without a sign-in cookie — and lets
any user who reads it make session RPC calls as any
other user, including running code in that user's
RStudio Pro session, via the Workbench HTTPS port.
Upgrading does not invalidate a secret already
read; the session RPC key must be rotated after
upgrading to 2026.12, from which the secret is no
longer placed in user processes and no longer
authorizes calls on behalf of another user over
the network.

Source: Posit advisory PSA-2026-0019
(https://docs.posit.co/announcements/posts/PSA-2026-0019.html).

## Why it's DPoP-shaped

The shared-secret impersonation family — Unstract's
default internal key plus caller-asserted tenant
(#133) is the closest kin. One server-wide string
authenticates the caller, and the identity being
acted for is asserted alongside it, so possession
of the string is possession of every identity on
the server. The secret was not even stolen from a
vault; it was handed to every user's process as
ambient configuration, readable by design.

Sender-constraining is the structural opposite of
a shared secret: each session's authority bound to
a key only that session holds, each call carrying
a proof that names its method and target. Reading
another user's environment then yields strings
that do not replay, and there is no master string
whose disclosure impersonates everyone at once.
Posit's own fix moves the same direction — remove
the secret from user processes, stop letting it
authorize cross-user calls over the network.

The honest boundary: this is an internal RPC
credential, not an OAuth access token, and DPoP
does not drop into that path unchanged; the angle
is the design principle. The remedy is 2026.12
plus key rotation on every node — rotation being
the admission that a disclosed shared secret stays
disclosed. No exploitation is reported in the
advisory checked.

## Notes / honesty checks

- Gating: authenticated user; launcher sessions
  enabled; reachability of the Workbench HTTPS
  port.
- Non-Python project: analysis only.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
