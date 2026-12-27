# One Hundred Twenty Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

The official A2A Java SDK (`a2aproject/a2a-java`),
disclosed 2026-12-18 (GHSA-5v7g-8v7c-2wg5,
Moderate; proof of concept against the published
1.5.1.Final artifacts): `AuthInterceptor` selects a
credential using a security-scheme name supplied by
the current remote Agent Card, and the shipped
`InMemoryContextCredentialService` keys credentials
only by `(sessionId, securitySchemeName)`. The
credential is not bound to the agent or origin it
was provisioned for.

So a multi-agent client that stores a bearer token
for trusted Agent A, then calls attacker-controlled
Agent B with the same credential service and logical
session, can be made to hand A's token to B: B
advertises A's public scheme name — readable from
A's unauthenticated `/.well-known/agent-card.json` —
and the interceptor retrieves the matching
credential and injects it into `Authorization` on
the request to B's different origin. No redirect is
involved. The advisory's PoC captures the finance
token at the malicious agent and replays it against
the trusted one: 401 without it, 200 with it, and a
protected artifact exposed. The advisory itself
bounds the blast radius by "the token's scopes,
lifetime, server-side authorization, and sender
constraints."

Source: GitHub advisory GHSA-5v7g-8v7c-2wg5
(https://github.com/a2aproject/a2a-java/security/advisories/GHSA-5v7g-8v7c-2wg5).

## Why it's DPoP-shaped

This is the token-misdelivery family in its
agent-protocol form, and the cleanest statement of
the missing control in the series so far: the
credential store had a name for the credential but
no notion of its *recipient*. A scheme name is a
label anyone can copy; an origin is an identity.
Keying bearer strings by a copyable label means any
counterparty who learns the label can collect the
string — and because the string is the identity,
collection is impersonation at the real Agent A.

Sender-constraining is the second wall, and the
advisory names it. A token bound to a
proof-of-possession key — the pattern RFC 9449
DPoP standardizes for OAuth access tokens — would
still be *sent* to Agent B by this bug, but it
would arrive as a dead string: presenting it to
Agent A requires signing with the client's private
key, which the scheme-name collision does not
exfiltrate. The misdelivery becomes a logged
non-event instead of a replayable credential.

The honest boundary: the primary fix is recipient
binding in the credential service — key credentials
by agent/origin, not by scheme name alone — and
that fix belongs in the SDK regardless of token
type. DPoP also only helps where the token issuer
and Agent A actually support sender-constrained
tokens; a static API key stored the same way stays
fully replayable. And this is a Java SDK: no Python
library retrofits it. The lesson travels, though:
in multi-agent clients, "which credential" is
inseparable from "for whom," and a bearer token
that cannot tell its holder from its thief makes
every lookup bug an impersonation bug.

## Notes / honesty checks

- Gating: the victim application must use
  `AuthInterceptor` with a credential service
  (including the shipped in-memory one), reuse the
  same service and logical session across agents,
  and actually resolve and call the malicious agent.
  The attacker needs neither the token nor the
  session ID.
- Severity is Moderate in the advisory listing; the
  write-capable-token impact is stated as
  conditional, not dynamically proven. No patched
  version is named in the advisory text checked on
  2026-12-19.
- No exploitation is reported in the advisory.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
