# One Hundred Twenty-Three Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

Agenta (self-hosted, up to and including v0.133.1),
disclosed 2026-12-18 (CVE-2026-155908, CRITICAL
9.3 CVSS v4.0 / 9.8 v3.1, GHSA-8vcf-qp96-h3cw):
when `AGENTA_AUTH_KEY` is unset or left as the
`replace-me` placeholder shipped in the self-hosting
example env files, the API accepts
`Authorization: Access replace-me` as the platform
administrator credential. The same value is the
signing key for `Secret` tokens.

An unauthenticated attacker who can reach such an
instance can call every `/admin/` route — reset any
user's password, create accounts and API keys for
any project, delete accounts, transfer organization
ownership — and sign `Secret` tokens for any user.
Instances with a strong, unique `AGENTA_AUTH_KEY`
are not affected; Helm installs refuse the
placeholder unless an existing secret is supplied.
Patched in 0.133.2.

Sources: NVD CVE-2026-155908
(https://nvd.nist.gov/vuln/detail/CVE-2026-155908);
GitHub advisory GHSA-8vcf-qp96-h3cw
(https://github.com/Agenta-AI/agenta/security/advisories/GHSA-8vcf-qp96-h3cw).

## Why it's DPoP-shaped

The default-credential family — Vanus (#12), Komodo
and WuKongIM before it — in its most compressed
form: one public placeholder string is simultaneously
the admin bearer credential *and* the token-signing
key. No theft is needed because there is nothing to
steal; the identity is printed in the example env
file, and the forger's mint is the same string.

Sender-constraining addresses the second half of
that sentence. Tokens bound to a holder's
proof-of-possession key (RFC 9449 DPoP) cannot be
minted into usefulness by a signing key alone: a
forged token still needs a proof signed by the
private key of the client it claims to represent.
That does not rescue a deployment whose admin API
accepts a public string — the placeholder must go,
and 0.133.2 is the fix — but it illustrates the
structural difference between "whoever knows the
secret is everyone" and "whoever holds the key is
themselves."

The honest boundary: this is a configuration-default
failure in a JavaScript/Python LLM-ops platform, not
an OAuth flow, and Agenta's `Secret` tokens are not
DPoP-issued today. DPoP does not fix shipping a
working placeholder credential; refusing to start,
or generating a random key on first boot, does. The
series lesson is narrower: when one shared string
is both the credential and the mint, a single
unchanged default converts the whole token system
into public property.

## Notes / honesty checks

- Gating: self-hosted instance reachable by the
  attacker with `AGENTA_AUTH_KEY` unset or left as
  `replace-me`. Strong-key and default Helm installs
  are not affected.
- The advisory credits multiple independent reporters;
  no exploitation is reported in the records checked.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
