# One Hundred Nineteen Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

orjson, the fast JSON library downloaded roughly
eight million times a day and depended on directly by
~3,000 PyPI packages (indirectly by ~17,000), has five
publicly disclosed, unpatched vulnerabilities
(Trail of Bits + OpenAI, disclosed 2026-12-10 after
103 days of unanswered outreach; CERT/CC VU#691395).
There is no fixed upstream release: latest 3.13.0 and
releases back to at least 3.10.6 are affected, and
downgrading is not a workaround.

The one that matters here is CVE-2026-111182
(CISA-enriched CVSS 8.2): `orjson.loads()` caches
object keys indexed by a weak 64-bit hash. An attacker
who controls a key name can collide with a cached key,
and the parser silently substitutes it — within one
parse, and persistently across parses in the same
worker. Trail of Bits' demonstration is a signed JWT:
payload `{"admin": false, "group:<chosen>": true}`
verifies correctly, stdlib `json.loads` reads it as
written, and `orjson.loads` reads it as
`{"admin": true}`. The signature was never broken.
The claims the application acted on were never signed.

The remaining four (CVE-2026-111186, CVE-2026-111189,
CVE-2026-120505, CVE-2026-120506, up to CVSS 9.8) are
memory-safety flaws in `dumps()`/`loads()` with
demonstrated code execution when serializing
attacker-influenced data. Recommended migration:
stdlib `json`, `jiter`, or Trail of Bits' temporary
fork `meteorjson` (maintained only until 2027-05-31).

Sources: Trail of Bits, "Unpatched critical
vulnerabilities in orjson" (2026-12-10); CERT/CC
VU#691395; CVE-2026-111182.

## Why it's DPoP-shaped — and where it isn't

This is not token theft, and sender-constraining does
not fix it. A DPoP-bound access token whose `cnf` claim
is rewritten by the resource server's own parser, or a
DPoP proof whose `htm`/`htu`/`jti` are substituted
after signature verification over the raw bytes, fails
in exactly the same place: verification is only as
sound as the parser that turns signed bytes into the
claims being checked. Proof of possession proves
possession of a key; it cannot prove the verifier read
the proof that was signed.

That is the lesson worth recording in this series,
because it is the boundary of the control the other
118 entries argue for. The verifier's JSON parser is
part of the trusted computing base, with the same
standing as the signature algorithm. pydpop parses
proof headers and claims with the Python standard
library `json` module and depends on nothing but
`cryptography` — not as a performance choice, but so
that the set of components that can silently rewrite a
verified claim stays as small as the protocol allows.
Minimal dependencies are a security property, and
this incident is what the alternative costs: a
transitive parser, chosen for speed, rewriting
authorization claims inside otherwise-correct
verification code, with no upstream fix to upgrade to.

The honest boundary: nothing here is retrofitted by a
DPoP library, and applications that parse tokens with
orjson must migrate regardless of sender-constraining.
DPoP answers "who may present this token"; it assumes
the verifier can read. This week, for a large slice of
the Python ecosystem, that assumption was the bug.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
