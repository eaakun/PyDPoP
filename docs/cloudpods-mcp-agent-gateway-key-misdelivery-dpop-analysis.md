# One Hundred Sixty-Eight Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

CVE-2026-162302, published 2026-12-30, MEDIUM
6.0 (CVSS v4.0): Yunion Cloudpods through
4.1.0-rc.4 let an authenticated project user
bind another user's AI gateway key to an MCP
agent by naming its `aiproxy_virtual_key_id` —
ownership was never verified — and point the
agent's `llm_url` at a server the attacker
controls. The platform then sent the victim's
plaintext gateway key as a Bearer token to that
server. The reporter reproduced it three of
three rounds on 4.0.4, including with a key ID
learned from an agent shared into their
project, while a direct request for the same
key was refused with 403. The gateway accepted
the stolen key without any platform login.

Sources: NVD record for CVE-2026-162302;
yunionio/cloudpods issue #26653 (published
2026-12-25, with reproduction results); fix
commit de409293652167e629b85040879e7bec692848f2.

## Why it's DPoP-shaped

Two bindings were missing at once. The key was
not bound to its owner at the point of use —
the llm service read it with an administrator
session and never compared owners — and it was
not bound to its destination, so any `llm_url`
the agent owner chose received it. That is the
series' recurring shape in MCP clothing: a
credential referenced by ID, resolved by a
privileged service, and delivered as a plain
string to whoever asks. Sender-constraining
the gateway credential would not have stopped
the platform from sending it, but the string
arriving at the attacker's server would have
been inert without the victim's proof key —
the theft would have produced evidence, not
access.

The honest boundary: DPoP does not fix a
missing ownership check, and the primary fixes
are exactly what the reporter suggested —
verify the caller can read the key at create,
update and use time, and send the key only to
the platform's own gateway address. Gating:
attacker is an authenticated project user who
knows the victim key's ID (learnable from a
shared agent). No exploitation beyond the
reporter's reproduction is reported in the
sources checked.

## Notes / honesty checks

- MEDIUM severity, but an MCP-agent feature in
  a mainstream cloud platform delivering another
  tenant's bearer key in plaintext — the
  misdelivery class, not a static-secret leak.
- Analysis only, no library pitch.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
