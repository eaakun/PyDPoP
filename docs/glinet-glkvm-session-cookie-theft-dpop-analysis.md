# One Hundred Seventy Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

CVE-2026-162443, published 2026-12-30, HIGH
8.6 (CVSS v4.0): GL.iNet glkvm-cloud 2.0.0
before 3.3.0 set its `sid` session cookie
without the HttpOnly flag, so script served
through the platform's own device-web proxy
route (`/web/:devid/:proto/:addr/*path`) could
read `document.cookie` and send an
administrator's session ID to a low-privileged
attacker, who could then replay it to hijack
the platform and its connected KVMs. The 3.3.0
release notes confirm the shape in plain
language: "a device's web page could read your
login session or act as you on the platform."
A sibling, CVE-2026-162444 (HIGH 8.8), had the
same cookie missing SameSite, enabling CSRF
against signed-in administrators.

Sources: NVD records for CVE-2026-162443 and
CVE-2026-162444; gl-inet/glkvm-cloud v3.3.0
release notes; fix commit
87cfcb1b5b751bbbf2c2d89b4b22e77943d825d3.

## Why it's DPoP-shaped

The session ID was a bearer string readable by
any script the platform proxied, and replayable
from anywhere once copied. The proxy turned
every connected device's web page into a
potential harvester of the operator's
credential, and nothing about the credential
itself distinguished the administrator's
browser from the attacker's replay. A
sender-bound session credential — one that must
be presented with a proof from a key the
script cannot read — would have made the
harvested string inert, even with the cookie
flags wrong.

The honest boundary: a session cookie is not
an OAuth access token, and DPoP proper does
not apply to it; the angle is the design rule,
not the protocol. The primary fixes are the
ones shipped in 3.3.0 — HttpOnly and SameSite
on the cookie, and confining the device-web
proxy. Gating: attacker is a low-privileged
user who can serve script through a proxied
device page and get an administrator to open
it. No exploitation is reported in the sources
checked.

## Notes / honesty checks

- Session-token theft and replay class, same
  family as earlier series entries on stolen
  session credentials.
- Analysis only, no library pitch.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
