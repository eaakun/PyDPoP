# One Hundred Sixty-One Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

CVE-2026-160938, published 2026-12-28, CRITICAL
9.3 (CWE-347): the XWiki OpenID Connect extension,
when the OpenID Connect Authenticator is used to
authenticate users, could accept an ID token
received in the authentication response without
verifying its signature. An unauthenticated
attacker could log in as any user, including
administrators, and then execute arbitrary code on
the server. The extension is not bundled with
XWiki Standard by default and must be installed
manually. Patched in OpenID Connect 2.26.0;
version 2.25.3 contains only a partial fix, and
the advisory states there is no known workaround
other than upgrading.

A sibling in the same batch, CVE-2026-160920
(HIGH 8.7, patched in 2.25.3), let any registered
user delete arbitrary objects — including the
objects defining access rights — by supplying an
unchecked consent identifier; that is an
authorization failure, noted here for context, not
the subject of this entry.

Sources: NVD records for CVE-2026-160938 and
CVE-2026-160920; XWiki advisories
GHSA-89rh-j7g3-3hrm and GHSA-68p4-rrp5-fx55;
fix commits 292d1eb4, d71eafeb and 131bf6ec.

## Why it's DPoP-shaped

An ID token whose signature is never checked is
not a credential at all — it is a claim typed by
whoever shows up. The attacker does not steal a
token, replay a token, or guess a secret; they
write the identity they want into a string and the
authenticator honours it. This is the limiting
case of the series' thesis: when a bearer string
is the identity, the strength of the whole system
is the strength of the one check that the string
is genuine, and here that check was absent.

The honest boundary is correspondingly sharp:
DPoP does not fix this. An ID token is not an
access token, and sender-constraining access
tokens issued after login does nothing against a
login that should never have succeeded. Signature
verification against the issuer's keys — with the
algorithm pinned, not taken from the token — is
the entire fix, and 2.26.0 is that fix; note the
partial fix in 2.25.3, which means "upgraded once"
is not the same as "patched". What the incident
demonstrates for sender-constrained design is the
defence-in-depth point only: every downstream
credential minted from an unverified assertion
inherits the forgery, so binding those credentials
to a holder key at least confines a stolen session
to the machine that holds the key. It does not
confine the forger. No exploitation is reported in
the sources checked.

## Notes / honesty checks

- Gating: only instances using the OpenID Connect
  Authenticator are affected; the extension is a
  manual install, not part of XWiki Standard.
- 2.25.3 is a partial fix for this CVE — deployments
  on it remain exposed until 2.26.0.
- Analysis only, no library pitch.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
