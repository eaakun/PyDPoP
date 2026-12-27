# Eighty-One Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

MaxKey — a single sign-on and identity management system —
shipped its official Docker image with the full default RSA
private key inside it, and its login endpoint accepts
externally supplied JWTs verified against that key. Anyone
who downloads the image can sign a login token for any
user, including `admin`, and walk in (CVE-2026-96783,
CRITICAL 10.0, published 2026-12-07).

The official MaxKey images ship a fixed key store,
`loginjwkkeystore.jwks`, that contains the full default
`maxkey_rsa` RSA private key — the private parameter `d`
included — rather than only the public key, and the key is
not regenerated during deployment. The `/sign/login/jwt`
endpoint verifies externally supplied JWTs with the
built-in `maxkey_rsa` public key. An unauthenticated
attacker who extracts the private key from the image can
sign a JWT offline with the `sub` claim set to any existing
and enabled username, such as `admin`, and obtain that
user's session, ticket, and privileges. The same private
key also signs some default application credentials, and
the public JWKS published for the default application
matches it — the key is not a leftover, it is the live
signing key for the default deployment.

The finding was discovered by the XlabAI Team of Tencent
Xuanwu Lab with the Atuin automated discovery engine, and
it is reproduced end to end against the official image:
download the database initialization SQL from `main`,
start the official `maxkeytop/maxkey:latest` and MySQL
images, extract `loginjwkkeystore.jwks` from the container,
sign a forged JWT offline, verify it against the default
application's public JWKS, and call `/sign/login/jwt` —
the response is the `admin` session, ticket, and
administrator privileges, with the server-side login
history recording a successful `Jwt` login as `admin`.

The impact does not stop at MaxKey itself. MaxKey is a
single sign-on system: it is usually the unified login
entry for other business systems. An attacker holding the
administrator identity can read and modify protected
users, applications, and authentication configuration, and
can impersonate any user into downstream systems integrated
with MaxKey — or delete users and break the trust
relationships those systems rely on. No fixed version is
available as of this review: the advisory (GHSA-98j5-7h45-7gj9)
names the flaw and the reproduction, and the fix commit is
referenced, but no release containing the fix is named in
the NVD record as of 2026-12-08.

The same disclosure batch carried four more MaxKey findings
that do not change the token story and are recorded here
only so they are not mistaken for it: CAS service tickets
not bound to their service URL (CVE-2026-77476), and three
tenant-scope authorization failures in the management and
OpenAPI endpoints (CVE-2026-77475, CVE-2026-96781,
CVE-2026-96782), plus an unauthenticated passkey
registration interface (CVE-2026-96784). All are
authorization failures by a holder of a legitimate
credential — the attacker holds the ticket or the admin
session and uses it where it should not reach. None is a
token-theft class, and none is claimed here.

Sources: NVD CVE-2026-96783
(https://nvd.nist.gov/vuln/detail/CVE-2026-96783); GitHub
Security Advisory GHSA-98j5-7h45-7gj9
(https://github.com/dromara/MaxKey/security/advisories/GHSA-98j5-7h45-7gj9).

## Why it's DPoP-shaped

The forgery family, thirtieth outing — and the
hardcoded-default-secret shape the series has tracked since
Kener #20, nest-admin #21, OpenDeepWiki and ng-antd-admin
#26, NextScan #35, WuKongIM #78, ONLYOFFICE #79, and
Komodo #80. When the signing secret is public or default,
anyone can mint the string, and the string alone opens the
door. A sender-constrained token changes that deal: the
string is not sufficient without the holder's private key,
so a forged string minted from a known secret fails
presentation. The honest boundary, as ever: DPoP does not
fix a shipped private key. The key still has to be
regenerated per deployment; what DPoP changes is whether
the forged string is worth anything afterwards.

What this one adds to the family is that the victim is the
identity system itself. The previous entries forged tokens
for a chat server, an office suite, a container manager.
MaxKey is the thing other systems ask "who is this?" — and
the answer is a JWT verified against a key anyone can read
out of the product's own image. Forging an admin token here
does not just open one application; it opens the front door
of every system that trusts MaxKey as its login, under any
identity the attacker chooses. The reproduction makes the
point with unusual clarity: the forged token passes the
relying party's own public-JWKS check, because the public
key and the private key are the same key pair, shipped
together. There is no verification failure to catch,
because nothing is being verified that the attacker does
not already hold.

The proof-key-hands test passes in the series' usual sense:
the attacker never holds any victim's key — there is no
victim key in this story at all, only a shipped signing
key. A deployment that issued its login tokens as
DPoP-bound would require the presenter to hold the private
key bound to that token at issuance; the attacker, who
minted the string offline from the image's key, has no such
key.

## Notes / honesty checks

- Gating, stated plainly: the attack requires a deployment
  running an official image that still carries the default
  key store, and a target username that exists and is
  enabled — `admin` in the default initialization data.
  A deployment that replaced the key store with its own
  generated key is not affected. The reason this still
  matters is that the key ships in the official image and
  is not regenerated during deployment: the default is the
  exposure, and the default is what the install flow
  produces.
- DPoP does not fix the shipped private key, and it does not
  fix the key store. Regenerating the key per deployment
  is the fix; the DPoP angle is the second line of defence:
  had the login tokens been sender-bound, the forged
  strings would have been unredeemable without each
  holder's proof key, and the shipped key would have
  minted strings instead of identities.
- The login token here is a MaxKey JWT session credential,
  not an OAuth access token — the same session-credential
  boundary the series recorded for OpenAM #45049 and Open
  OnDemand #55171. The shape carries over (a bearer string
  the server accepts as identity); the protocol does not.
  pydpop issues DPoP-bound OAuth tokens; it does not issue
  MaxKey login tokens, and this piece claims nothing else.
- MaxKey is a Java project, not a Python one, and this is
  analysis, not a pitch: pydpop is a Python library and
  has no role in fixing MaxKey. Replacing the key store is
  the fix. What carries over is the control shape — a
  token bound to its holder's key survives the server that
  accepts a stranger's forgery — and that is the only
  claim this piece makes about DPoP.
- No new issue or report was filed against MaxKey for this
  piece: the advisory and the CVE are published, and the
  discoverers are credited in the advisory. This analysis
  does not disturb anyone.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
