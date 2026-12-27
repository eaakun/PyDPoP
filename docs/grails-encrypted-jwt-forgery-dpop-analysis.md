# One Hundred Twelve Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

Apache Grails Spring Security REST plugin, disclosed
2026-12-15 (CVE-2026-129701, CRITICAL 9.8): the
plugin's encrypted-JWT support accepted a JWT
encrypted to the application's RSA **public** key
without any signature, when
`grails.plugin.springsecurity.rest.token.storage.jwt.useEncryptedJwt`
is enabled. Encryption to a public key proves
nothing about the sender — anyone can do it — so an
unauthenticated remote attacker who has the public
key authenticates as any user. The plugin also
deserialized the principal claim of such a token,
allowing code execution where a usable class is on
the classpath.

Affected: 7.0.0-M4 through 7.0.17, 7.1.0 through
7.1.7, 7.2.0 through 7.2.4, 8.0.0-M1 through 8.0.0,
plus the pre-ASF `org.grails.plugins:spring-security-rest`
1.5.0.M3 through 7.0.0-M3 (no fix will be released).
Applications using the default signed JWTs are not
affected. Fixed in Grails 7.0.18, 7.1.8, 7.2.5 and
8.0.1; tokens issued before the upgrade are no
longer accepted.

Sources: NVD CVE-2026-129701
(https://nvd.nist.gov/vuln/detail/CVE-2026-129701);
Apache advisory via oss-security
(http://www.openwall.com/lists/oss-security/2026/12/15/24).

## Why it's DPoP-shaped

The token-forgery family (series #108 ShareFile,
#104 Hanko, #93 NewClaw and thirty-odd predecessors),
with a textbook twist: confidentiality was mistaken
for authenticity. An encrypted-but-unsigned JWT is a
sealed envelope anyone can seal. The verifier checked
that the token was addressed to it and never asked
who sent it — the exact confusion sender-constraining
exists to prevent, one layer down. A DPoP-bound
presentation requires a proof signed by the holder's
private key over the method, URL and token hash;
there is no public-key-encryption shortcut around
possession of the key.

The honest boundary: DPoP does not fix a verifier
that accepts unsigned tokens, and this token is the
plugin's own session JWT, not an OAuth access token
from a DPoP-aware issuer. The fix is the upgrade —
verify signatures, reject unsigned encrypted tokens,
stop deserializing principal claims from untrusted
input. What the incident proves is the recurring
shape: wherever "the string is the identity" and
authenticity checks are optional, identity gets
minted offline by strangers.

## Notes / honesty checks

- Gating: only deployments that opted into encrypted
  JWTs (`useEncryptedJwt`) are affected; the default
  signed-JWT configuration is not.
- No exploitation is reported in the records checked.
- Sibling disclosure the same day, CVE-2026-129108
  (OAuth callback token delivery), is series #110.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
