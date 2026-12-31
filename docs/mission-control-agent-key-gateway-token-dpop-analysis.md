# One Hundred Sixty-Nine Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

CVE-2026-162428, published 2026-12-30, HIGH
8.5 (CVSS v4.0): Mission Control before 3.0.0
mapped operator-scoped agent keys to the global
operator role instead of confining them to
their own agent. A holder of such a key could
call `/api/gateways/connect` to obtain the real
gateway bearer token, and use
`/api/exec-approvals` to overwrite other
agents' execution allowlists, removing command
approval gating. The 3.0.0 release notes
describe the fix as completing the confinement
of agent-scoped API keys; all versions up to
and including 2.4.1 are affected.

Sources: NVD record for CVE-2026-162428;
builderz-labs/mission-control v3.0.0 release
notes; fix commit
da169ad0b8636b8d20ce7e75be0c1e92eed8b2f1.

## Why it's DPoP-shaped

A scoped key that can read out the unscoped
credential above it is not scoped at all — the
string it retrieves carries the full authority,
and whoever holds the string holds the
authority, from anywhere. That is the
bearer-string failure in its purest form: the
gateway token's power was never tied to the
gateway's own key material, so disclosing it
to a lower-privilege holder was equivalent to
handing over the gateway. A sender-constrained
gateway credential would have made the
disclosed string unreplayable without the
gateway's proof key, leaving the attacker with
only the (still serious) in-application
authorization bug, not a portable master key.

The honest boundary: DPoP does not fix the
role-mapping bug, and the attacker here starts
with a legitimate agent key — confinement of
scoped keys, as shipped in 3.0.0, is the
primary fix. No exploitation is reported in
the sources checked.

## Notes / honesty checks

- Gating: attacker holds an operator-scoped
  agent key on a self-hosted deployment.
- Analysis only, no library pitch.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
