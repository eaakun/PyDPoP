# One Hundred Sixty-Four Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incidents

Two pgwire advisories, both published 2026-12-28,
both in `SimpleOidcValidator::validate()` in
versions 0.37.0 through 0.44.0 — the OIDC
validator a PostgreSQL wire-protocol server uses to
decide which database user a presented token logs
in as.

CVE-2026-160835 (HIGH 7.7, CWE-287): the validator
accepted any RS256 token from the configured
issuer without audience validation, so an attacker
could replay a victim's access token issued for
another OAuth client of the same identity provider
to log in as the victim's database user.

CVE-2026-160836 (HIGH 8.7, CWE-287): the validator
matched database users against the mutable
`preferred_username` or unverified email claims
instead of `sub`, so an attacker with an identity
provider account could set their own
`preferred_username` or email to another database
user's name and log in as that user, including
superuser roles.

Sources: NVD records for CVE-2026-160835 and
CVE-2026-160836; fix commits e402b331 and
7fb89f8f in sunng87/pgwire; the corresponding
VulnCheck advisories. The NVD records checked name
no fixed release version.

## Why it's DPoP-shaped

The first flaw is cross-client token replay: a
token issued for some other application of the
same issuer — a lower-value client, a leaked log
line, a token the victim never meant for a
database — is spent at the database because the
validator checked who signed it and not whom it
was for. The second is identity matching on claims
the presenter controls: `preferred_username` and
unverified email are labels, not identifiers, and
matching accounts on them lets any IdP user wear
another user's name into a superuser session.
Together they are the two halves of token
acceptance done loosely — audience unchecked on
the way in, subject matched on mutable strings.

The honest boundary: audience validation and
matching on `(iss, sub)` are the primary controls,
and the fix commits implement them; DPoP is not a
substitute for either. Where sender-constraining
changes the outcome is the replay path: a victim
token bound to its original client's key cannot be
re-presented to the database by whoever copied the
string. It changes nothing on the second path —
the attacker presents their own legitimately issued
token and would hold its proof key; only refusing
to match on mutable claims closes that door. No
exploitation is reported in the sources checked.

## Notes / honesty checks

- Gating: deployments must use the simple OIDC
  validator; the replay path additionally needs a
  victim token from another client of the same
  issuer, while the claims path needs only an IdP
  account with a settable username or email.
- No fixed release version is named in the NVD
  records checked — verify the fix commits are in
  the build before relying on an upgrade.
- Analysis only, no library pitch.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
