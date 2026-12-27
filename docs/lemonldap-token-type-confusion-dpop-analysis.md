# One Hundred Forty-One Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

LemonLDAP::NG, the OW2 web-SSO system, shipped
security releases 2.16.11 / 2.21.7 / 2.24.0
(Debian DSA-6730-1, 2026-12-22; CVEs in NVD
2026-12-23, no CVSS assigned in the records
checked). Eighteen CVEs in the batch; five are
one shape — a token accepted for a purpose it was
never issued for:

- CVE-2026-156979: the OAuth2 handler accepts
  authorization codes and refresh tokens as access
  tokens. All three live in the same session
  database and the handler looks up the Bearer
  string without checking the session type. An
  intercepted, unexchanged code accesses protected
  virtual hosts with no client secret and no PKCE
  verifier.
- CVE-2026-156977: PKCE bypass via a repeated
  `code_verifier` parameter — the second and third
  values overwrite the stored challenge and method,
  so `code_verifier=x&code_verifier=x&code_verifier=plain`
  always validates for public clients.
- CVE-2026-156978: with certificate auth by Ajax
  enabled (non-default), the one-time authentication
  token is posted to `window.location.pathname`;
  a `//evil.example/` path sends it to an external
  host, where it logs in as the victim.
- CVE-2026-156975: one-time tokens are a timestamp
  plus 16 random bits at default settings —
  guessable, including second-factor registration
  tokens.
- CVE-2026-135672: a second-factor login token can
  be replayed as a registration token, letting an
  attacker who knows the password register their
  own second factor.

Sources: Debian DSA-6730-1
(https://lists.debian.org/debian-security-announce/2026/msg00653.html);
NVD records for the five CVEs; upstream issues
linked from each record (e.g.
https://gitlab.ow2.org/lemonldap-ng/lemonldap-ng/-/issues/3886).

## Why it's DPoP-shaped

Every failure here is a string being believed
outside its context: type (code vs refresh vs
access), purpose (login vs registration), holder
(whoever presents it), entropy (16 bits). The
session database lookup in CVE-2026-156979 is the
purest form — the handler never asked what kind
of token it was holding, only whether the string
existed. That is the bearer model taken literally:
possession is identity, purpose is implied.

Sender-constraining attacks the holder axis, and
it composes with the type axis: a DPoP-bound access
token requires a proof from the bound key, so a
refresh token or authorization code presented as a
Bearer string fails for lack of a `cnf` binding to
prove against, and a stolen access token fails
without the key. Purpose binding is the same idea
one level up — a token minted for second-factor
login should be cryptographically unusable as a
registration token, not merely checked against a
pending-login flag.

The honest boundary: DPoP fixes none of the five
bugs. The PKCE parameter-parsing flaw, the 16-bit
one-time tokens, and the `//host` form-post are
parser and entropy bugs that need their patches;
one-time login tokens are not OAuth access tokens
and sit outside RFC 9449. What sender- and
purpose-binding change is the blast radius when —
not if — the next token lands in the wrong context.
Upgrade first; the batch also contains auth-bypass
and XSS items outside this entry's scope.

## Notes / honesty checks

- Gating varies per CVE: intercepted code (156979,
  156977), non-default `sslByAjax` plus a clicked
  link (156978), mandatory second factor plus
  self-registration (135672).
- Non-Python project: analysis only.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
