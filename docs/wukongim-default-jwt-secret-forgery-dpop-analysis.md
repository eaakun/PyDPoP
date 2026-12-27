# Seventy-Eight Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

WuKongIM — a self-hosted, high-performance instant-messaging
server written in Go — let an unauthenticated remote attacker
walk into its administrative console with a token minted
offline from a secret printed in the public source
(CVE-2026-145558, HIGH 8.6, published 2026-12-05).

The manager HTTP server, the web console's backend, is
enabled by default and bound to `0.0.0.0:5300`; the project's
own `docker-compose.yaml` publishes that port. Every route on
it except login, static assets, and metrics is gated by a
JWT middleware that accepts any HS256 token signed with
`options.G.Jwt.Secret` — and the shipped default of that
secret is the fixed string `secret_wukongim`, set in
`internal/options/options.go:711`. The code has a fallback
that generates a random per-install secret, but it only runs
when the secret is the empty string, so the hardcoded default
prevents it from ever running; the shipped `config/wk.yaml`
leaves `jwt.secret` commented out. A default deployment
therefore signs and verifies manager tokens with a value
anyone can read on GitHub.

The middleware performs no authorization check beyond the
signature: any token whose `username` claim is non-empty
passes, and no downstream handler checks that username
against a configured account. The forged token reaches the
full manager and cluster API — `/cluster/messages` (search
and read stored message payloads for any user and any
channel), `/cluster/users`, `/cluster/channels` and their
subscribers, `/cluster/conversations`, `/connz` (every live
connection with device and remote IP), plus state-changing
routes such as `/conn/kick` and the cluster slot-migration
and election endpoints. The attacker needs no account, no
credential, and no interaction with a victim: reach port
5300, sign a token with the public secret, read everyone's
messages.

The finding was reported by hieuPenguinnn as a static source
review of the pinned release tag `v2.2.5-20260422` — no
request was sent to a live deployment — and is documented in
a full write-up with pinned source locations. The affected
range is 2.0.8-20241129 through 2.2.5-20260422. Upstream has
responded in PR #1167, which hardens Manager authentication
in v3: constant-time password comparison, and a startup
warning when `manager.jwt_secret` equals a known published
default (`wukongim-dev-manager-secret` or
`secret_wukongim`). No fixed release version is named in the
NVD record as of 2026-12-06, and the PR warns rather than
rotates — deployments that never changed the default stay
exposed until their operator sets a unique `jwt.secret` and
invalidates existing tokens. The reporter's proposed fix is
the structural one: default the secret to empty so the
random per-install fallback actually runs.

Sources: NVD CVE-2026-145558
(https://nvd.nist.gov/vuln/detail/CVE-2026-145558); VulnCheck
advisory
(https://www.vulncheck.com/advisories/wukongim-2.0.8-20241129-through-2.2.5-20260422-manager-api-authentication-bypass-via-default-jwt-secret);
researcher write-up
(https://hackmd.io/@hieund/wukongim-default-jwt-secret-manager-api-auth-bypass);
upstream PR #1167
(https://github.com/WuKongIM/WuKongIM/pull/1167).

## Why it's DPoP-shaped

The forgery family, twenty-seventh outing — and the
hardcoded-default-secret shape the series has tracked since
Kener #20, nest-admin #21, OpenDeepWiki and ng-antd-admin
#26, and NextScan #35. When the signing secret is public or
default, anyone can mint the string, and the string alone
opens the door. A sender-constrained token changes that
deal: the string is not sufficient without the holder's
private key, so a forged string minted from a known secret
fails presentation. The honest boundary, as ever: DPoP does
not fix a hardcoded secret. The secret still has to be
replaced; what DPoP changes is whether the forged string is
worth anything afterwards.

This one sharpens the family in a way worth naming: the
forgery does not even need to impersonate a known admin.
The middleware accepts *any* non-empty `username`, so the
attacker invents an identity — `____manager` in the
write-up's example — and the server treats it as an
administrator. There is no victim whose token is stolen and
no account whose password is guessed; the credential is
conjured from a public string and a signature algorithm
that asks no further questions. That is the purest form of
"the string is the identity" this series has documented:
the identity itself is minted offline.

The proof-key-hands test passes in the series' usual sense:
the attacker never holds any victim's key — there is no
victim key in this story at all, only a public signing
secret. A deployment that issued its manager tokens as
DPoP-bound would require the presenter to hold the private
key bound to that token at issuance; the attacker, who
minted the string offline, has no such key. The token that
leaks through a missing check in dotCMS #77 was a live
string handed to the wrong person; here the string is
manufactured by the wrong person. Both fail the same way
once the string stops being sufficient on its own.

## Notes / honesty checks

- Gating, stated plainly: the attack requires network reach
  to the manager port. An operator who set `jwt.secret` to
  a strong unique value, or who set a non-empty
  `managerToken`, or who never exposed port 5300 to
  untrusted networks, is not exploitable through the
  default secret. The reason this still matters is that
  the default is the exposure: the manager server is on
  and externally bound out of the box, and the project's
  own compose file publishes the port. Defaults are the
  deployment for most users.
- DPoP does not fix the hardcoded secret, and it does not
  fix the open port. Rotating to a unique `jwt.secret` is
  the fix; binding the manager server to loopback or an
  internal interface is the other fix. The DPoP angle is
  the second line of defence: had the manager tokens been
  sender-bound, the forged strings would have been
  unredeemable without each holder's proof key, and the
  public secret would have minted strings instead of
  identities.
- The manager token here is a server-issued JWT, not an
  OAuth access token — the same session-credential boundary
  the series recorded for OpenAM #45049 and Open OnDemand
  #55171. The shape carries over (a bearer string the
  server accepts as identity); the protocol does not.
  pydpop issues DPoP-bound OAuth tokens; it does not issue
  WuKongIM manager tokens, and this piece claims nothing
  else.
- The write-up establishes the chain by static source
  review only: route registration, default configuration
  values, the signing key, and the absence of any
  membership or permission check are all pinned to source
  lines; no proof-of-concept token was generated against a
  running instance, and the exact wire format accepted by
  the `golang-jwt` parser in the shipped build was not
  runtime-tested. The vulnerability is not in doubt — the
  default secret and the accept-any-username middleware
  are both in the public source — but no live deployment
  was probed, and none should be.
- No remote code execution is established by this report,
  and it does not establish decryption of end-to-end
  encrypted payloads where a deployment adds its own
  client-side encryption above the stored payload. What is
  established is disclosure of other parties' stored
  messages and administrative control of the cluster.
- WuKongIM is a Go project, not a Python one, and this is
  analysis, not a pitch: pydpop is a Python library and
  has no role in fixing WuKongIM. Setting a unique
  `jwt.secret` is the fix. What carries over is the
  control shape — a token bound to its holder's key
  survives the server that accepts a stranger's forgery —
  and that is the only claim this piece makes about DPoP.
- No new issue or report was filed against WuKongIM for
  this piece: issue #1051 and the hardening PR #1167
  already exist, and the CVE is published. This analysis
  does not disturb anyone.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
