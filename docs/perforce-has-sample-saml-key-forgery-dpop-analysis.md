# One Hundred Thirty-Seven Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

Perforce Helix Authentication Service (HAS),
CVE-2026-149110, published 2026-12-22 (CRITICAL
9.3, CVSS 4.0): HAS 2021.2 through 2026.1 uses a
sample private key that ships with the product and
is publicly available as its default SAML identity
provider signing key. This applies when
`SAML_CERT_FILE` is not set and `CERT_FILE` still
points to the bundled sample certificate. An
unauthenticated remote attacker can therefore forge
signed SAML assertions for any application that
uses HAS as its SAML identity provider — assertions
the relying applications will verify successfully,
because the signature is genuine; only the signer
is wrong. Version 2026.2 is unaffected.

Source: Perforce advisory
(https://portal.perforce.com/s/cve/a91Qi000003N8mLIAS/has-saml-assertion-forgery-through-default-certificate).

## Why it's DPoP-shaped

The shipped-secret forgery family — Hitachi (#8),
mcp-context-forge (#9), Teable (#130) — one layer
up the stack: not an application token but the
identity provider's own signing key. Every
downstream check can be perfect and it changes
nothing, because the trust anchor itself is public.
A bearer assertion signed by a public key is a
bearer string with extra ceremony: whoever holds
the sample key — which is everyone — can mint
identity.

The honest boundary: SAML assertions are not OAuth
access tokens, and DPoP (RFC 9449) does not apply
to them directly. The transferable principle is
proof-of-possession: holder-of-key confirmation,
where the assertion is bound to a key the subject
must prove they hold, is SAML's own answer to the
same missing control — a forged or stolen
assertion without the subject key is inert. And
the configuration lesson generalizes exactly:
a default that silently signs with a sample key
must fail closed at startup, the way the fixed
releases in this series eventually learned to.

The remedy is 2026.2, or setting a unique
certificate via `SAML_CERT_FILE` now; assertions
minted under the sample key should be treated as
untrusted retroactively. No exploitation is
reported in the sources checked.

## Notes / honesty checks

- Gating: only deployments still on the bundled
  sample certificate; correctly configured HAS
  installs are not affected.
- Non-Python project: analysis only.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
