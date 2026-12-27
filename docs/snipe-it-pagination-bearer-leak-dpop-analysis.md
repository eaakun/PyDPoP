# One Hundred Twenty-Seven Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

Snipe-IT 8.8.0 (fixed in 8.8.1), GHSA-cf4m-f928-928g
published 2026-12-03, CVE-2026-156143 assigned and
published to NVD 2026-12-20 (HIGH 7.0 CVSS v4.0 /
MEDIUM 6.1 v3.1): two sync adapters introduced in
v8.8.0 followed a next-page URL taken verbatim from
the remote response body, without re-validating it,
while continuing to attach the configured auth header.

The admin-supplied base URL is validated
(`App\Rules\ExternalUrl`), but only at form-submission
time; the runtime pagination path never invoked the
rule. A hostile upstream — a compromised vendor API,
an attacker-operated endpoint, or a plain-HTTP MITM —
returns a next-page URL pointing at an arbitrary host,
and Snipe-IT's scheduled `snipeit:pull-inventory` job
(or an on-demand sync) sends the second-hop request,
credential attached, to that host. The same hop is an
SSRF primitive against loopback, RFC-1918, and the
cloud-metadata address.

The two adapters differ in what leaks. The Microsoft
Intune adapter passes Graph's `@odata.nextLink`
straight to `Http::get()`, so the leaked credential is
a live OAuth 2.0 access token from the client-credentials
flow against the customer's own Azure app registration —
with the device-management scopes the push feature
requires, usable to read and write every managed device
in the customer's tenant for its ~60-minute lifetime.
The Custom HTTP adapter attaches its configured bearer,
basic, or API-key credential to the attacker-chosen
next-page host. The fix re-bases runtime next-page URLs
onto the scheme, host, and port of the admin-configured
base URL, keeping only path and query — the pattern the
in-tree Meraki client already followed.

Sources: GitHub Security Advisory GHSA-cf4m-f928-928g
(https://github.com/grokability/snipe-it/security/advisories/GHSA-cf4m-f928-928g);
NVD CVE-2026-156143
(https://nvd.nist.gov/vuln/detail/CVE-2026-156143);
fix commit 72f268716cd87edacbaf3eecadd54a0ac439f043.

## Why it's DPoP-shaped

The token-misdelivery family, pagination edition —
the same shape as axios (#73), pdfmake (#122), and
a2a-java (#120), with a twist worth naming: the
credential boundary was enforced exactly once, when
the admin typed the base URL, and then trusted for
every request the server made afterwards. But the
server, not the admin, chooses the second URL — the
upstream does. A guard that runs at configuration
time and not at request time is a guard on the
honest path only.

Sender-constraining changes what the second hop
delivers. A DPoP-bound Intune access token captured
at the attacker host is a dead string: presenting it
to Microsoft Graph requires a proof signed by
Snipe-IT's private key, bound to the method and URL,
which the pagination response never carried. The
SSRF half still needs its patch — re-basing the URL
onto the configured origin is the right fix, and it
is what shipped — but the credential half stops
being a cross-tenant identity the moment the token
can tell its holder from its thief.

The honest boundary: Snipe-IT is a PHP application,
the Intune token is issued by Microsoft's platform
(not DPoP-bound today), and the Custom HTTP adapter's
basic/API-key credentials were never DPoP-issuable.
The attack also needs influence over a configured
upstream's responses; it is not unauthenticated
against an arbitrary Snipe-IT instance. The transferable
rule is the recurring one: validate the destination
on every hop that carries a credential, not just the
first — and where possible, make the credential
itself refuse to work for anyone but its holder.

## Notes / honesty checks

- Gating: a sync adapter must be configured against
  an upstream the attacker can influence or intercept;
  no Snipe-IT account is needed.
- No exploitation is reported in the advisory checked;
  disclosure lag is noted honestly — GHSA 2026-12-03,
  NVD 2026-12-20.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
