# Seventy-Nine Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

ONLYOFFICE Workspace — the self-hosted office suite and
collaboration portal — signed every user's authentication
token with the same shared default key, in every
installation, until version 12.9.0 (CVE-2026-142118,
CRITICAL 9.8, published 2026-12-07).

The portal's authentication token is the pass a user
presents after sign-in, SSO login, or opening a confirmation
link. In Workspace 12.8.0 and earlier, those passes were
signed with a shared default key: one key, shipped with the
product, the same on every deployment. An unauthenticated
remote attacker who knows that key can forge an
authentication token offline and present it to the portal as
any user — including an administrator — with no credential,
no account, and no interaction with a victim.

The vendor's own 12.9.0 release notes say it plainly:
"Previously, these passes were signed with a shared default
key. Now, each ONLYOFFICE Workspace installation gets its
own unique secret key." The fix rotates every installation
to a per-install unique key, and every user has to sign in
again after the update because tokens signed under the old
key stop working. That forced re-login is the tell: the old
key was not merely weak, it was shared, and every token it
ever signed is untrusted the moment the update lands.

ONLYOFFICE is the most widely deployed product this series
has covered in the forgery family — a mainstream office
suite, not a niche self-hosted tool — which is what makes a
shared default signing key here a different order of
exposure from the same bug in a small project. The affected
range is every Workspace version through 12.8.0; the fix is
12.9.0, released November 2026.

Sources: NVD CVE-2026-142118
(https://nvd.nist.gov/vuln/detail/CVE-2026-142118); ONLYOFFICE
Workspace 12.9 release notes
(https://www.onlyoffice.com/blog/2026/11/onlyoffice-workspace-12-9).

## Why it's DPoP-shaped

The forgery family, twenty-eighth outing — and the
hardcoded-default-secret shape the series has tracked since
Kener #20, nest-admin #21, OpenDeepWiki and ng-antd-admin
#26, NextScan #35, and WuKongIM #78. When the signing
secret is public or default, anyone can mint the string,
and the string alone opens the door. A sender-constrained
token changes that deal: the string is not sufficient
without the holder's private key, so a forged string minted
from a known secret fails presentation. The honest boundary,
as ever: DPoP does not fix a shared default key. The key
still has to be replaced — which is exactly what 12.9.0
does, per installation. What DPoP changes is whether the
forged string is worth anything afterwards.

What this one adds to the family is scale and silence. A
shared default in a niche tool endangers its handful of
deployments; the same bug in a mainstream office suite
endangers every deployment that ever installed it and never
changed a setting it never knew existed. Nothing in the
product told the operator the key was shared — the release
notes are the first public statement that it was. The
forgery needs no victim, no phishing, and no vulnerability
in the attacker's own infrastructure: the key is the product
itself, and the portal cannot tell a token the server minted
from one an attacker minted, because they are signed with
the same key.

The proof-key-hands test passes in the series' usual sense:
the attacker never holds any victim's key — there is no
victim key in this story at all, only a shared signing
secret. A deployment that issued its authentication tokens
as DPoP-bound would require the presenter to hold the
private key bound to that token at issuance; the attacker,
who minted the string offline, has no such key.

## Notes / honesty checks

- Gating, stated plainly: the attack requires knowing the
  shared default key. The NVD record states the attacker
  "who knows this key" can forge tokens, and the vendor
  confirms the key was shared across installations; the
  record does not publish the key value itself, and this
  piece does not reproduce it. The exposure is bounded by
  whether a given deployment still runs 12.8.0 or earlier
  — 12.9.0 rotates to a per-install key and invalidates
  the old tokens.
- DPoP does not fix the shared default key, and it does not
  fix the upgrade. Rotating to 12.9.0 is the fix; the DPoP
  angle is the second line of defence: had the portal's
  tokens been sender-bound, the forged strings would have
  been unredeemable without each holder's proof key, and
  the shared secret would have minted strings instead of
  identities.
- The authentication token here is a portal session
  credential, not an OAuth access token — the same
  session-credential boundary the series recorded for
  OpenAM #45049 and Open OnDemand #55171. The shape
  carries over (a bearer string the server accepts as
  identity); the protocol does not. pydpop issues
  DPoP-bound OAuth tokens; it does not issue ONLYOFFICE
  portal tokens, and this piece claims nothing else.
- ONLYOFFICE is not a Python project, and this is analysis,
  not a pitch: pydpop is a Python library and has no role
  in fixing ONLYOFFICE. Upgrading to 12.9.0 is the fix.
  What carries over is the control shape — a token bound
  to its holder's key survives the server that accepts a
  stranger's forgery — and that is the only claim this
  piece makes about DPoP.
- No new issue or report was filed against ONLYOFFICE for
  this piece: the CVE is published and the fix is shipped.
  This analysis does not disturb anyone.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
