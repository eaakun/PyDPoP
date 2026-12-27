# One Hundred Thirty-Six Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

@fastify/jwt, GHSA-c76c-2mq5-6g7m /
CVE-2026-157213, published 2026-12-22 (HIGH 8.1):
when the verification key is a function — the
usual setup for JWKS or `kid` lookups, accepting a
Node-style callback or returning a promise — and
the application calls the callback form
`fastify.jwt.verify(token, [options,] callback)`,
the plugin does not wait for verification to
complete. The callback fires with `err` set to
`null` and a pending Promise as the decoded value,
for any token at all: forged, unsigned
(`alg: none`), expired, malformed. An application
that decides on `err` accepts an arbitrary token
from an unauthenticated client; the real
verification error surfaces later as an unhandled
rejection that terminates the process under default
Node.js settings. Valid tokens are accepted as
expected, which makes the failure easy to miss.
Fixed in @fastify/jwt 10.2.10; the deprecated
fastify-jwt package is affected from 4.0.0 and will
not receive a fix. `request.jwtVerify`, the
promise form, and static keys are not affected.

Source: GitHub Security Advisory
GHSA-c76c-2mq5-6g7m
(https://github.com/fastify/fastify-jwt/security/advisories/GHSA-c76c-2mq5-6g7m).

## Why it's DPoP-shaped

The forged-token family — Kafka's non-verifying
validator, Authlib's key confusion, Daptin's cache
(#134) — with the purest mechanism yet: the
verifier runs, it just answers before it knows.
Every check the application believed it had —
signature, expiry, algorithm — was scheduled, not
performed. A token system is only ever as strong
as the moment the verdict is read, and here the
verdict was read from an empty envelope marked
success.

The honest boundary comes first this time: DPoP
does not fix a verifier that does not wait. If a
DPoP proof check were wired through the same
callback shape, it would inherit the same empty
envelope. What sender-constraining adds, when the
proof is verified on a path that actually
completes, is a second, independent verdict the
attacker must also forge — and forging it requires
the holder's private key, not just a well-formed
string. Defense in depth only counts when the
layers fail independently; this bug is a lesson in
checking that they do.

The remedy is the upgrade to 10.2.10, or the
promise form until then. No exploitation is
reported in the advisory checked.

## Notes / honesty checks

- Gating: callback form plus function key
  (plugin-level, global, or per-call); other call
  shapes unaffected.
- Non-Python project: analysis only.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
