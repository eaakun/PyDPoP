# One Hundred Thirty Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

Teable self-hosted 1.7.0 through 1.10.0, including the
2026-12-19 release build, CVE-2026-70625 published
2026-12-21 (CRITICAL 9.2 CVSS v4.0 / HIGH 8.1 v3.1,
CWE-1188): when neither `BACKEND_JWT_SECRET` nor
`SECRET_KEY` is set, the backend signs and verifies
JWTs with a built-in secret published in the project's
public source code, and the instance starts with only
a log warning. The vendor's own standalone Docker
example ships with `SECRET_KEY` commented out — the
insecure path is the documented path.

An unauthenticated remote attacker who knows a valid
user ID or base ID signs a token with the public
secret and impersonates that user, instance
administrators included, or takes owner permissions
on the base: read, modify, delete. No fixed version
is named in the record checked; the mitigation is to
set `BACKEND_JWT_SECRET` or `SECRET_KEY` to a private
value and restart.

Sources: NVD CVE-2026-70625
(https://nvd.nist.gov/vuln/detail/CVE-2026-70625);
VulnCheck advisory
(https://www.vulncheck.com/advisories/teable-1.7.0-through-1.10.0-authentication-bypass-via-built-in-default-jwt-signing-secret);
source references in the NVD record
(`resolve-secret.ts`, `secret-specs.ts`, standalone
Docker example `.env`).

## Why it's DPoP-shaped

The forged-token family — Hitachi (#8),
mcp-context-forge (#9), Kener (#20), nest-admin
(#21), Agenta (#123) — with the volume turned up:
the signing secret is not merely shipped, it is the
fallback the deployment example leads you into, and
the only alarm is a log line nobody is paged on. A
warning in a log is not a control; it is a note to
the future incident report.

Sender-constraining changes what a forged string
buys. A token minted offline with a public secret
still has to be presented, and a DPoP-bound
deployment asks the presenter for a proof signed by
the holder's private key, bound to method and URL.
The attacker has the secret everyone has; they do
not have the key only the holder has. Forgery
collapses back to what it should be: a string that
looks right and proves nothing.

The honest boundary: DPoP does not fix a default
secret. The fix is fail-closed startup — refuse to
boot, or generate and persist a random secret — and
operators on affected versions should set the secret
now and treat existing tokens as compromised. Teable
is a TypeScript application; this analysis is about
the shape, not a library pitch. The transferable
rule: a credential system whose default state is
"anyone can mint" has no authentication, only the
appearance of it — and appearance is exactly what a
proof-of-possession check refuses to accept.

## Notes / honesty checks

- Gating: only deployments where neither
  `BACKEND_JWT_SECRET` nor `SECRET_KEY` is set;
  attacker needs a valid user ID or base ID.
- No exploitation is reported in the sources checked;
  no fixed version named as of 2026-12-22.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
