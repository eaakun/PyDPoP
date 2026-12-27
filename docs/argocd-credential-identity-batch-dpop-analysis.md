# One Hundred Forty-Six Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

Argo CD, four CVEs published 2026-12-24, one
theme: credentials and identity assertions
believed because of where they sat, not because
anyone proved possession.

- CVE-2026-159574 (HIGH 8.9): unauthenticated
  attackers who know the shared `X-Hook-UUID`
  can forge Bitbucket Cloud push webhooks naming
  an attacker-controlled API host, and Argo CD
  sends it stored repository usernames,
  passwords, or tokens for any configured
  repository. Fixed in 3.4.15 / 3.5.9 / 3.6.3
  (GHSA-q4f6-wc8m-r246).
- CVE-2026-159575 (HIGH 8.2): the generated Dex
  configuration, with all `$secret` references
  resolved to plaintext, is written to
  `/tmp/dex.yaml` world-readable (0644). Any
  local user can read the Dex client secret and
  the OIDC, GitHub, GitLab, and LDAP connector
  credentials and impersonate Argo CD to identity
  providers. Fixed in 3.4.15 / 3.5.9 / 3.6.3
  (GHSA-8cfq-7w4v-ggm3).
- CVE-2026-159571 (HIGH 8.8): when Argo CD lacks
  its own values, it forwards client-supplied
  identity and target-cluster headers to proxy
  extension backends. Authenticated users,
  including local accounts without groups, can
  forge `Argocd-User-Groups` or
  `Argocd-Target-Cluster-URL` to gain roles or
  redirect backends to attacker clusters. Fixed
  in 3.4.19 / 3.5.13 / 3.6.7
  (GHSA-fjhc-m6c2-3224).
- CVE-2026-159579 (HIGH 8.3): the ApplicationSet
  cluster generator passes the
  `last-applied-configuration` annotation of
  cluster Secrets into templates; a user who can
  create ApplicationSets and read the generated
  Applications can copy it into a visible field
  and obtain registered clusters' credentials.
  Fixed in 3.3.19 / 3.4.13 / 3.5.7
  (GHSA-hr74-g9pw-j38m).

Sources: NVD records for the four CVEs; the
GitHub Security Advisories named above.

## Why it's DPoP-shaped

Each flaw treats a string as proof. A webhook
payload names a host, and stored credentials
are delivered to it — the credential-misdelivery
shape of entries #127, #132, and #140, here
triggered by a forged event rather than a
redirect. A generated config file holds resolved
OIDC client secrets at world-readable
permissions, so the client identity Argo CD
presents to providers is copyable by any local
process. Identity headers from the client are
forwarded to backends as if Argo CD had asserted
them — unsigned identity claims again, the
ContextForge shape of entry #142, this time as
plain HTTP headers. And cluster credentials
ride along in an annotation that templates can
surface.

Sender-constraining speaks to two of the four.
A DPoP-bound token delivered to the webhook
attacker's host cannot be replayed against the
real repository or API without the proof key,
and identity assertions signed by the asserting
party — with the proof bound to method and
target — cannot be forged by the client whose
headers are merely being forwarded. Static
repository passwords, Dex client secrets, and
cluster credentials in annotations get no such
protection; they are strings, and strings copy.

The honest boundary: the fixes are destination
validation on webhook-triggered credential use,
file permissions and secret handling for the
Dex config, stripping client identity headers,
and keeping Secret annotations out of templates.
DPoP provides none of those. No exploitation is
reported in the sources checked.

## Notes / honesty checks

- Gating differs per CVE: the webhook flaw
  needs the shared hook UUID; the Dex flaw needs
  a local account or process; the header and
  ApplicationSet flaws need authenticated access
  with specific permissions.
- Sibling Argo CD CVEs the same day (Secret
  masking, CVE-2026-159567; an old-version
  allowlist flaw, CVE-2026-159580) and Argo
  Workflows' unverified client tokens
  (CVE-2026-159561, information disclosure only)
  are not covered here.
- Non-Python project: analysis only, no library
  pitch.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
