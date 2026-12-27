# One Hundred Fifty-Six Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

authentik, CVE-2026-160087, published 2026-12-26
(CRITICAL 9.4): authentik before 2026.5.9, and
2026.8.0 before 2026.8.7, matched users in its
OAuth2 federated JWT handling by username only.
An attacker who could get a federated OIDC source
to issue a JWT carrying a chosen username could
obtain tokens as that existing user — and convert
the account into a service account. A sibling flaw
in the same release, CVE-2026-160086 (CRITICAL
9.3), let crafted paths beginning with
`/outpost.goauthentik.io` skip the proxy outpost's
session checks entirely, reaching protected
upstreams anonymously.

Sources: NVD records for CVE-2026-160087 and
CVE-2026-160086; authentik fix commits
3114275248457c65e45e777c45775e7475b3bf8c and
2286e7d90e49a17a50e0bb4251de2f7694e21d1e.

## Why it's DPoP-shaped

Federation is an identity-binding ceremony: a JWT
from an external issuer must be bound to exactly
one local principal through issuer and subject,
never through a mutable, attacker-choosable label
like a username. Matching on username alone turns
every federated source into a mint for tokens in
any existing user's name. The tokens issued are
then ordinary bearer strings — whoever presents
them is the victim, and converting the account to
a service account makes the impersonation durable
rather than session-scoped.

The honest boundary: sender-constraining the
issued tokens would not have stopped this, because
the attacker is the legitimate recipient of the
mis-issued token and would bind it to their own
key. The fix is the patch — bind federated
identities on (iss, sub), not on a name. Where
binding earns its place is the adjacent economics:
tokens an IdP issues to the *right* principal
should not be replayable by anyone who copies
them, and an identity provider is exactly where
that guarantee has to start. No exploitation is
reported in the sources checked.

## Notes / honesty checks

- Gating: the attacker needs a federated OIDC
  source that will issue a JWT with a chosen
  username; the record still scores this
  CRITICAL 9.4.
- Python project: analysis in the series' usual
  form; fixed in 2026.5.9 and 2026.8.7.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
