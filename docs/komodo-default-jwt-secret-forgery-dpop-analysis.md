# Eighty Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

Komodo — Mogh Tech's self-hosted Docker and server
management platform — shipped a published default value
for the secret that signs its login tokens, and sent those
tokens in cleartext when its Core was exposed over plain
HTTP. Two ways to steal the same login token, in one
release (CVE-2026-133538, CRITICAL 9.8; CVE-2026-133543,
MEDIUM 6.8; both published 2026-12-07).

The forgery first. Komodo 1.13.0 through 2.3.4 ships with
a published default for the secret used to sign login
tokens — the `KOMODO_JWT_SECRET` placeholder printed in
the project's own shipped `compose.env` and the default in
`config/core.config.toml`. A deployment that copies the
shipped compose file verbatim, as the install guides tell
it to, signs every login token with that placeholder. An
unauthenticated attacker who knows the published value can
create valid login tokens for any user — including Komodo's
internal System user — and gain privileged access to the
Komodo API without credentials. Deployments that set their
own secret, or leave it empty so Komodo generates a random
one at startup, are not affected; the exposure is exactly
the deployments that trusted the shipped default.

Then the cleartext. Komodo 2.3.4 and earlier sends login
tokens in cleartext when Core is exposed over plain HTTP
without a proxy that enforces HTTPS. Komodo does not
enforce TLS at the Core level itself, and the shipped
example configuration permits plain-HTTP exposure. A
network observer on the path between a client and Core can
capture a login token and reuse it with that user's
permissions until it expires — by default, 24 hours.

The two flaws are independent routes to the same string:
one mints it offline from a public secret, the other lifts
it off the wire. Either alone would qualify; together they
are the series' cleanest demonstration that the login token
was protected by neither its signature nor its transport.

The same disclosure batch carried four more Komodo findings
that do not change the token story and are recorded here
only so they are not mistaken for it: a DOM XSS on the
login page (CVE-2026-133542), no per-token revocation
(CVE-2026-133544), a disabled-user check missing from the
account-management API (CVE-2026-133546), an unauthenticated
Periphery v1 JSON-RPC endpoint (CVE-2026-133539, end-of-life
v1 only), and a shell-injection in Deployment settings
(CVE-2026-133540, authenticated, Write + Execute). None of
those is a token-theft class, and none is claimed here.
No fixed version is named in the NVD records as of
2026-12-08; the mitigation stated in the records is to set
a unique secret (or leave it empty for a random one) and to
terminate TLS in front of Core.

Sources: NVD CVE-2026-133538
(https://nvd.nist.gov/vuln/detail/CVE-2026-133538); NVD
CVE-2026-133543
(https://nvd.nist.gov/vuln/detail/CVE-2026-133543);
Komodo `compose/compose.env` and `config/core.config.toml`
(https://github.com/moghtech/komodo).

## Why it's DPoP-shaped

The forgery family, twenty-ninth outing — and the
hardcoded-default-secret shape the series has tracked since
Kener #20, nest-admin #21, OpenDeepWiki and ng-antd-admin
#26, NextScan #35, WuKongIM #78, and ONLYOFFICE #79. When
the signing secret is public or default, anyone can mint
the string, and the string alone opens the door. The
cleartext half is the cleartext family, fifth outing, after
mcp-remote #6 and Webmin #53: a token sent in the clear is
a token handed to whoever is listening. A sender-constrained
token changes both deals at once: the string is not
sufficient without the holder's private key, so a forged
string minted from a known secret fails presentation, and
a captured string lifted off the wire fails presentation
too. The honest boundary, as ever: DPoP does not fix a
published default secret, and it does not add TLS. The
secret still has to be replaced and the transport still has
to be encrypted. What DPoP changes is whether the stolen
string is worth anything afterwards.

What this one adds to the family is the pairing. Most
entries in this series document one theft channel; Komodo
documents two, for the same token, in the same release —
one at issuance, one in transit — and each makes the other
worse. An operator who fixes the secret but leaves Core on
plain HTTP still leaks tokens to the network; an operator
who adds TLS but keeps the placeholder secret still lets
anyone mint tokens offline. The token was the only control,
and it was unprotected at both ends.

The proof-key-hands test passes in the series' usual sense:
the attacker never holds any victim's key — in the forgery
half there is no victim key at all, only a public signing
secret, and in the cleartext half the captured string is a
bearer string with no proof attached. A deployment that
issued its login tokens as DPoP-bound would require the
presenter to hold the private key bound to that token at
issuance; the attacker, who minted the string offline or
copied it off the wire, has no such key.

## Notes / honesty checks

- Gating, stated plainly: the forgery requires a deployment
  that kept the shipped default secret — one that set its
  own secret or left it empty is not affected. The
  cleartext capture requires Core exposed over plain HTTP
  without a TLS-enforcing proxy, and a network observer on
  the path. Both are deployment choices, and both are the
  shipped defaults: the install flow hands the operator a
  compose file with the placeholder filled in and an
  example configuration that permits plain HTTP.
- This piece does not reproduce the literal placeholder
  secret value. It is printed in the project's public
  compose file; naming it here would add nothing to the
  analysis, and the mechanism — a shipped placeholder
  used as the signing secret — is fully described without
  it.
- DPoP does not fix the published default secret, and it
  does not add TLS. Setting a unique `KOMODO_JWT_SECRET`
  (or leaving it empty so one is generated) and putting
  Core behind TLS are the fixes; the DPoP angle is the
  second line of defence: had the login tokens been
  sender-bound, the forged and captured strings would have
  been unredeemable without each holder's proof key.
- The login token here is a Komodo session credential, not
  an OAuth access token — the same session-credential
  boundary the series recorded for OpenAM #45049 and Open
  OnDemand #55171. The shape carries over (a bearer string
  the server accepts as identity); the protocol does not.
  pydpop issues DPoP-bound OAuth tokens; it does not issue
  Komodo login tokens, and this piece claims nothing else.
- Komodo is a Rust project, not a Python one, and this is
  analysis, not a pitch: pydpop is a Python library and
  has no role in fixing Komodo. Replacing the secret and
  adding TLS are the fixes. What carries over is the
  control shape — a token bound to its holder's key
  survives the server that accepts a stranger's forgery —
  and that is the only claim this piece makes about DPoP.
- No new issue or report was filed against Komodo for this
  piece: the CVEs are published. This analysis does not
  disturb anyone.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
