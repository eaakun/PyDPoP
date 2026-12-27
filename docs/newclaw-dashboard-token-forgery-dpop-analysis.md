# Ninety-Three Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

NewClaw — a local-first cognitive assistant with a web
dashboard — signed its dashboard session tokens with an
HMAC key that fell back to a publicly known value
whenever the `DASHBOARD_PASSWORD` environment variable
was not set. CVE-2026-96779 (CRITICAL 9.8, NVD published
2026-12-10, GHSA-jpx8-29mp-v4hw, fixed in 2.0.1): a
remote attacker who can reach the dashboard forges a
bearer cookie token offline, `authMiddleware` accepts
it, and the forged session opens the protected routes —
configuration, maintenance, restart, chat, trace,
memory, and tool metadata. Earlier source revisions
signed with an empty key even when a password had been
configured through the web UI, and version 2.0.0 used a
hardcoded fallback key when authentication was enabled
without a stored password hash — three ways to arrive
at the same unsigned secret.

No theft is needed. The attacker mints the credential
on demand, from a key the project itself published by
omission. The dashboard is the control plane of an
agent that runs tools on the operator's machine, so a
forged session is not a read-only peek — it is the keys
to the assistant.

Sources: NVD CVE-2026-96779
(https://nvd.nist.gov/vuln/detail/CVE-2026-96779);
GitHub advisory GHSA-jpx8-29mp-v4hw
(https://github.com/rovanni/NewClaw/security/advisories/GHSA-jpx8-29mp-v4hw).

## Why it's DPoP-shaped

The forgery family, thirty-second occurrence — the same
shape as Kener #20, nest-admin #21, OpenDeepWiki and
ng-antd-admin #26: a signing key that was never secret,
a bearer string anyone can mint. A sender-constrained
token is exactly what a minted string cannot redeem:
the forged cookie carries no proof key, and the proof
key never existed anywhere the attacker could reach.
The token stops being the identity the moment it has
to prove who holds it.

The honest boundary: DPoP does not fix the fallback
secret, and a deployment whose tokens are not
key-bound gains nothing until they are. The fix is the
one 2.0.1 ships — a real key, and no silent fallback —
plus setting `DASHBOARD_PASSWORD` and rotating any
sessions minted under the old key. Sender binding
decides whether a hardcoded secret is a takeover or a
curiosity; the key decides whether the token is worth
forging at all.

## Notes / honesty checks

- Gating: the attacker needs network reachability to
  the dashboard; the fallback applies only where
  `DASHBOARD_PASSWORD` is unset (or, in 2.0.0, where
  no stored password hash exists). Deployments with a
  configured secret were not affected by this exact
  path.
- Retrospective CVE publication: the advisory was
  published 2026-07-20 and the 2.0.1 fix released
  2026-07-21; the CVE record only published 2026-12-10.
  Only pre-2.0.1 deployments are still exposed, on the
  same pattern as ng-antd-admin #26.
- NewClaw is a young, small project (a Clawdbot-lineage
  fork) and a Node.js/TypeScript codebase; pydpop is a
  Python library with no role in fixing it. Upgrading
  to 2.0.1 and setting a real dashboard password is
  the fix.
- No new issue or report was filed against NewClaw for
  this piece: the advisory is published and the patch
  is shipped.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
