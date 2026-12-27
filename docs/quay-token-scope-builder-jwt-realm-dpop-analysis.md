# One Hundred Twenty-Six Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

Red Hat Quay, disclosed 2026-12-19/20 in RHSA errata
(RHSA-2026:119309 and siblings, updated images issued
2026-12-19): four token-binding failures in one
container registry, all rated Important by Red Hat.

- **Scope not bound to the credential**
  (CVE-2026-125930, HIGH 8.1): a signed grant issued
  by Quay's legacy v1 API carries the full rights of
  the account named in it, regardless of the scope of
  the credential used to obtain it. A read-only OAuth
  token can therefore read private repository metadata
  and set the account password — account takeover from
  the weakest credential the account ever issued.
  Mitigation: block `/v1/` (or `PUT /v1/users/`) at a
  proxy if no client still uses the legacy API.
- **Scope not compared at authorization**
  (CVE-2026-125931, HIGH 8.1): the OAuth application
  authorization endpoint does not compare the scope
  requested for a new token with the scopes of the
  credential used to authorize the application. A
  limited-scope token can mint a token with any scope
  its user can approve — read-only escalates to
  repository, organization, or user administration.
  Red Hat notes no configuration blocks this path.
- **Builder JWT in the logs** (CVE-2026-85461,
  HIGH 7.5): quay-builder logs its registration JWT
  verbatim at INFO level on startup. In OpenShift
  deployments cluster logging collects container
  stdout, so anyone with namespace `view` permission
  or log-platform access can read the JWT and
  impersonate the builder, reaching push/pull tokens
  and SSH deploy keys.
- **Realm URL not validated** (CVE-2026-85472,
  HIGH 8.6): the proxy-cache client and repository
  mirror worker follow the `WWW-Authenticate` realm
  URL supplied by an upstream registry without
  boundary verification. A controlling or compromised
  upstream redirects Quay's token requests to
  arbitrary internal endpoints (SSRF) and can exfiltrate
  user-stored registry credentials — the realm-confusion
  shape this series met in ORAS .NET (#76), now in the
  registry server itself rather than the client.

Sources: Red Hat CVE pages CVE-2026-125930,
CVE-2026-125931, CVE-2026-85461, CVE-2026-85472
(https://access.redhat.com/security/cve/CVE-2026-125930
and siblings); RHSA-2026:119309
(https://access.redhat.com/errata/RHSA-2026:119309);
NVD records of the same IDs, published 2026-12-20.

## Why it's DPoP-shaped

Four bugs, one missing discipline: a token's authority
was never bound to the thing that was supposed to
limit it — not to its scope (twice), not to its holder
(the logged JWT is a bearer string anyone with log
access can present), and not to its destination (the
realm URL is followed wherever the upstream points).

The scope pair is the sharpest lesson for token
design. Least-privilege scopes exist precisely to
bound the blast radius of a leaked credential: the
read-only CI token in a log file or a stolen laptop
is supposed to be a small loss. Quay's two flaws
invert that — the weakest token an account ever
issued is exchangeable, by design of the bug, for
the strongest. Sender-constraining (RFC 9449 DPoP)
attacks the same blast radius from the other side:
a stolen read-only token that only its holder's key
can present cannot be exchanged by the thief at all.
Neither control substitutes for the other — scope
checks must still be enforced server-side, and a
legitimate holder abusing a scope flaw is not stopped
by proof-of-possession — but a token that is both
scope-bound and sender-bound fails closed twice.

The builder JWT is the classic stolen-bearer shape:
a credential printed where operators look, replayable
by whoever reads it. A proof-bound registration token
would make the log line a dead string. The realm flaw
is the misdelivery family again: credentials sent to
an endpoint chosen by the counterparty, where binding
the request to the configured origin — and, for OAuth
tokens, to the holder's key — is the missing check.

The honest boundary: Quay is not a Python project and
its registry tokens are not DPoP-issued today; this is
analysis, not a drop-in fix. The patches and errata
images are the remedy. What transfers is the design
rule the four CVEs share: every token must be bound —
to its scope, its holder, and its destination — or the
weakest copy of it defines the security of the account.

## Notes / honesty checks

- Gating: the scope flaws require holding some valid
  credential of the victim account (any scope); the
  builder JWT requires log/namespace-view access; the
  realm flaw requires mirroring or pull-through proxy
  caching against an untrusted or compromised upstream.
- No exploitation is reported in the Red Hat records
  checked; both scope CVEs were discovered by Dave
  O'Connor (Red Hat).

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
