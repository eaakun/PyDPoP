# Sixty-Four Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

Eight projects, one default key. Between 2026-11-28 and 2026-11-29,
NVD published eight hardcoded-JWT-signing-key CVEs — six on the 28th,
two on the 29th — all HIGH 7.3 (CNA assessment, VulDB), all the same
shape: the signing key ships in public source as a default value, and
an attacker who reads the repository forges any user's token offline.
All eight issues were filed in July 2026 by the same reporter (lx915),
on the same template; the CVE numbers arrived four months later. This
is a batch disclosure, not eight new 0days.

Seven of the eight are HS256 symmetric keys. The eighth —
Spring-Cloud-Platform — is an RSA key, and forges RS256 tokens
instead. It gets its own paragraph below.

| CVE | Project | Key location & value | Fix status |
|---|---|---|---|
| CVE-2026-138055 | Cloud-CV EvalAI (AI evaluation platform) | `settings/common.py`, `SECRET_KEY` default | Fixed: commit 9c430a7c (PR #5115); production startup fails outright on an unsafe key |
| CVE-2026-138056 | SonicJS (CMS) | `packages/core/src/middleware/auth.ts:14`, fallback constant `"your-super-secret-jwt-key-change-in-production"` | Partial: vendor added a bootstrap check (warning in dev, error in prod), but issue #1043 proves deployments without an explicit `JWT_SECRET` — including the official `my-sonicjs-app` template, which defaults `ENVIRONMENT="development"` — still sign with the public constant |
| CVE-2026-138074 | sponge (Go dev framework) | `pkg/jwt/option.go:21`, `defaultSigningKey = []byte("CaqGzKLUsmWWbWI6F5EZbLwHsQeJ5RLyYTwBqa3mDKY6")` | No fix; issue #153 |
| CVE-2026-138075 | shopizer (Java e-commerce) | `sm-core/src/main/resources/authentication.properties:6`, `jwt.secret=aSecret`, injected via `@Value` into `JWTTokenUtil.java:50` | Unfixed; fix PR #1109 pending; issue #1108 |
| CVE-2026-138083 | gpmall (Java mall) | `JwtTokenUtils.java:35`, hardcoded key used for both signing and verification; `AESUtil.java:32` holds a second hardcoded AES key | Unfixed; project unresponsive; issue #226 |
| CVE-2026-138087 | aurora (Java blog) | `application-prod.yml:81`, `jwt.secret: aurora`, Base64-decoded in `generalKey()` and used for both signing and verification | Unfixed; project unresponsive, rolling releases with no version numbers; issue #185 |
| CVE-2026-138166 | Spring-Cloud-Platform (≤3.0) | `ace-modules/ace-admin/src/main/resources/application.yml`, `RsaKeyHelper.generateKey`, hardcoded `rsa-secret` | Unfixed; project unresponsive; issue #63 |
| CVE-2026-138202 | Marmotedu iam (≤1.6.3) | `configs/iam-apiserver.yaml`, `newJWTAuth`, `jwt.key` is the single string key `dfVpOK8LZeJLZHYmHdb1VdyRrACKpqoo` | Unfixed; project unresponsive; issue #101 |

The RSA case, CVE-2026-138166, deserves its own paragraph because
the mechanism differs: the key is an asymmetric pair, so the attacker
holds the private key from the repository and signs RS256 tokens —
same forgery, different algorithm family. The other seven are
symmetric HS256 keys, where one public string signs and verifies
everything. (On 138202's algorithm, see the honesty checks: the
issue never writes "HS256" — the reading is inferred from the
evidence.)

The exploit shape is identical across all eight: take the key from
public source, sign any user ID or role offline, present it as
`Authorization: Bearer`. SonicJS issue #1043 ran the full
proof-of-concept matrix: no header → 401, no role → 403, wrong key →
401, admin token signed with the public fallback key → 201 write
success. Only the public constant passes. shopizer issue #1108 breaks
the payload down further: the token carries only `sub` (username), a
fixed `aud=api`, and `iat`/`exp`; beyond the signature, the server
checks only that the username exists and the password-reset time —
every field the attacker controls.

Impact is bounded: only deployments that never changed the default
key. But all eight shipped with no startup warning, and the
reporter's words in every issue are the same — most users probably
never change the default. That is the root cause this family keeps
re-proving.

Sources: NVD records for all eight CVEs; GitHub issues (EvalAI
#5150, SonicJS #1043, sponge #153, shopizer #1108, gpmall #226,
aurora #185, Spring-Cloud-Platform #63, iam #101); EvalAI fix commit
9c430a7c; shopizer fix PR #1109.

## Why it's DPoP-shaped

A signing key printed in public source means the signature is no
signature at all — eight projects proving it at once. When "holding
the string" is the entire credential, one leaked default equals every
default deployment fallen. A sender-constrained token splits the
string from the proof key: even someone holding the signing key
cannot redeem a token without the holder's proof key. The patch
closes this door; binding makes the next default key a non-event.

## Notes / honesty checks

- DPoP does not fix a hardcoded key, and it is not a substitute for
  rotating the key and upgrading. Of the eight, only EvalAI has a
  released fix; SonicJS is partial; shopizer's fix PR is still
  awaiting acceptance; the other five are unresponsive with no fix.
  Do not read this as "all fixed".
- Only deployments that never changed the default key are affected;
  deployments that rotated the key are outside the blast radius.
- aurora carries an extra precondition: a forged token must also pass
  a Redis session lookup, so the target user needs an active session
  within the 7-day TTL.
- gpmall's second hardcoded key matters: the AES key in
  `AESUtil.java:32` lets an attacker reproduce the full
  token-encryption flow, not just the signature.
- Disclosure timeline: the issues are from July 2026; the CVE numbers
  are from November. These are four-month-old public issues that only
  now received CVE numbers — not fresh 0days. SonicJS #1043 is itself
  a follow-up to a report closed on 2026-10-26.
- Scores: 7.3 HIGH is the CNA (VulDB) assessment on all eight; the
  NIST/NVD assessment is still N/A, and the two 11-29 records carry
  vulnStatus Deferred. NVD records the two as CWE-320; their issue
  reports cite CWE-798/CWE-321.
- On 138202's algorithm: the issue never writes "HS256". The HS256
  reading is inferred from the evidence — a single string-form key,
  verified by `jwt.verify` with the same shared secret, plus a second
  fixed value (`asfdlajsdfaf234`) in the compiled `dist/config.js` —
  and is labeled as inference, not as the issue's own wording.
- The forgery family's twenty-first occurrence, and its first batch
  outing: eight in two days. The previous twenty were single-project
  stories; this one is a systemic default-key disease — one reporter,
  one template, one week of July issues, four months later eight
  CVEs.
- The fix worth copying: EvalAI and SonicJS did not "pick a stronger
  default" — they made the default an error (EvalAI fails production
  startup; SonicJS errors in production bootstrap). The family's
  first fail-closed repair pattern, isomorphic to the series' own
  rule that verification failure defaults to refusal.
- No new issue or PR was filed against any of the eight projects for
  this piece: all eight were already reported in July, five
  maintainers never answered, and shopizer's fix PR #1109 already
  exists from the reporter. This analysis does not disturb anyone.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
