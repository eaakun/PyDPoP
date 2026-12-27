# One Hundred Thirty-Four Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

Daptin through 0.13.84, GHSA-f2q3-963q-6wwp
published 2026-12-20 (critical), CVE-2026-156554
published to NVD 2026-12-21 (CRITICAL 9.8): the
embedded Olric cache and cluster-membership
listeners can bind to a non-loopback interface by
default, with no client authentication configured.
Olric is trusted application infrastructure — and
Daptin caches authentication state in it.

Per the NVD record, an unauthenticated attacker who
can reach the cache listener can store forged
`jwt`-prefixed tokens that `CheckExtractedJWT()`
accepts without signature validation, impersonating
administrators, or delete OTP and rate-limit keys
to replay one-time codes. Daptin 0.13.85 defaults
both listeners to 127.0.0.1 for single-node installs
and requires an explicit bind IP for clustered
setups; the workaround on earlier releases is
`DAPTIN_OLRIC_BIND_ADDR=127.0.0.1` plus network
policy between nodes.

Sources: GitHub Security Advisory
GHSA-f2q3-963q-6wwp
(https://github.com/daptin/daptin/security/advisories/GHSA-f2q3-963q-6wwp);
NVD CVE-2026-156554
(https://nvd.nist.gov/vuln/detail/CVE-2026-156554).

## Why it's DPoP-shaped

The forged-token family (#8, #9, #130) through a
side door: the attacker does not forge a signature
or guess a secret — they write the *verdict* into
the cache the verifier consults. A token check that
can be answered by an unauthenticated cache write is
not a check; it is a suggestion box. And the OTP
half rhymes: one-time codes are only one-time if
the state that remembers their use cannot be edited
by the person replaying them.

Sender-constraining changes what a planted cache
entry buys. If presenting a token requires a proof
signed by the holder's private key — verified
against the key bound at issuance, not against a
cache anyone can write — then a forged `jwt` entry
is inert: the attacker can plant the string, but
cannot produce the proof that makes the string an
identity. The cache stops being a mint.

The honest boundary: DPoP does not fix an exposed
unauthenticated cache; binding Olric to loopback or
a private interface (0.13.85) and treating cache
contents as untrusted input to auth decisions are
the remedies, and network reachability to the
listener is required — this is not exploitable
against a correctly firewalled deployment. The
GHSA text is also more conservative than the NVD
record ("may affect cached authentication
decisions"); both are cited as they stand. The
transferable rule: every cache that answers
authentication questions is part of the
authentication system, with the same exposure rules
— and a proof-of-possession check that consults
only the presenter's key cannot be pre-answered by
writing to shared state.

## Notes / honesty checks

- Gating: Olric listener reachable by the attacker
  (non-loopback bind, no network policy).
- No exploitation is reported in the advisory
  checked; GHSA 2026-12-20, NVD 2026-12-21.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
