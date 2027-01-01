# One Hundred Seventy-Three Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

Two advisories from the official MCP
Registry, both about credentials bound to
the wrong thing.

First, GHSA-8p79-pvq8-5m34 (published
2026-12-29; CVE-2026-163682 in NVD on
2026-12-31, MEDIUM 6.1 CVSS v4.0 / 6.8
CVSS v3.1): the Registry authorized writes
by GitHub login name, granting
`io.github.<login>/*` publish rights
without binding them to the stable numeric
account ID. If a GitHub login was released
and re-registered by someone else, the new
account inherited publishing access to the
former owner's namespace — publish, edit,
or change the status of their server
entries. Registry v1.8.44 introduced
numeric-ID binding, but populated
registries must also complete a backfill
rollout; deferred namespaces remain
exposed until reconciled.

Second, GHSA-wf9q-5m7r-8266 (published
2026-12-30, medium, no CVSS): in
mcp-publisher v1.3.6 through v1.8.57, a
GitHub personal access token supplied via
`--token` or `MCP_GITHUB_TOKEN` was sent
to the selected registry with no warning
about custom destinations, and the token
exchange followed redirects, which could
forward the token to another destination.
A registry that receives a PAT can reuse
it within its permissions, including to
publish as the user on other registries
that accept it. v1.8.58 warns before
sending a supplied token to a custom
registry and refuses redirects during the
exchange; the advisory recommends
`login github-oidc` in GitHub Actions
where supported.

Sources: modelcontextprotocol/registry
advisories GHSA-8p79-pvq8-5m34 and
GHSA-wf9q-5m7r-8266; NVD record for
CVE-2026-163682.

## Why it's DPoP-shaped

Neither flaw steals a token in flight;
both are binding failures, which is the
series' underlying subject. A namespace
was bound to a mutable, reusable string —
a login name — instead of the immutable
account behind it, so whoever later held
the string held the identity. A PAT was
bound to no audience at all: a portable
bearer string that any receiving registry
could replay elsewhere, forwarded across
redirects without a destination check.
The fixes move in the sender-constraining
direction even where DPoP itself is not
the mechanism: bind authorization to a
stable identifier that cannot change
hands, and prefer short-lived,
audience-bound OIDC credentials over a
raw PAT that works anywhere it lands.

The honest boundary: DPoP would not have
fixed the namespace reuse — the attacker
authenticates with their own legitimately
issued GitHub credential, so the proof key
would be in the attacker's hand; only
numeric-ID binding plus the operator
backfill closes it, and the advisory is
explicit that the ID check cannot
establish who controlled a login before a
binding was recorded. For the PAT flaw,
gating matters: the publisher must supply
a valid token to an untrusted destination,
directly or through a redirect. No
exploitation is reported in the sources
checked.

## Notes / honesty checks

- The PAT advisory is medium severity with
  no CVSS score; it is included because it
  is the official MCP publishing path
  forwarding a reusable credential across
  destinations — the misdelivery class in
  the ecosystem this series tracks.
- Analysis only, no library pitch.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
