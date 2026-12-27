# One Hundred One Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

Incus — the system container and VM manager — shipped
two token-disclosure flaws in the same release window,
both fixed in 7.7.0, both published to NVD 2026-12-11:

- **CVE-2026-150324** (HIGH 7.3, GHSA-37v2-35hc-m379):
  `incus webui` starts a loopback HTTP proxy that
  forwards requests to the remote server with the
  caller's own credentials, protected by a random token
  — and handed that token to the browser as part of a
  URL on a command line. Command lines are readable by
  every local user via `/proc/<pid>/cmdline` or `ps`, so
  any other user on the machine could read the token
  and port and send API requests through the proxy with
  the victim's privileges: for a typical administrative
  client, full control of the Incus server.
- **CVE-2026-150331** (CRITICAL 9.0,
  GHSA-44g3-g988-46rg): `GET /1.0` returned the complete
  server configuration, credentials included, to anyone
  holding the read-only `viewer` or `user` relation
  under OpenFGA — including the OpenFGA token itself,
  which converts read-only access into administrative
  access. The same batch leaked Ceph keys through
  downloadable VM logs and storage-pool records through
  backups and migration streams.

A proxy whose only guard is a token printed where every
local user can read it, and a read-only role that can
read the admin token: in both cases the string was the
identity, and the string was lying around.

Sources: NVD CVE-2026-150324
(https://nvd.nist.gov/vuln/detail/CVE-2026-150324) and
CVE-2026-150331
(https://nvd.nist.gov/vuln/detail/CVE-2026-150331);
GitHub advisories GHSA-37v2-35hc-m379
(https://github.com/lxc/incus/security/advisories/GHSA-37v2-35hc-m379)
and GHSA-44g3-g988-46rg
(https://github.com/lxc/incus/security/advisories/GHSA-44g3-g988-46rg).

## Why it's DPoP-shaped

The disclosed-token replay family, twice in one batch:
a live credential readable by a lower-privileged party
— a local user, a read-only viewer — and replayable at
full privilege. A sender-bound proxy token read from a
command line, or a sender-bound admin token read from
`GET /1.0`, is inert in the reader's hands: presentation
requires the holder's proof key, which was never in
`/proc` and never in the configuration response. The
disclosures stay disclosures; the privilege escalation
does not happen.

The honest boundary: neither Incus token is an RFC 9449
OAuth access token, and DPoP does not fix
over-disclosing API responses or putting secrets on
command lines. The fix is the one 7.7.0 ships: keep the
proxy token out of the process list and filter
configuration responses by what the caller may see. A
third Incus flaw in the same batch, CVE-2026-150341
(OIDC audience unset, tokens issued to other
applications replayable), is deliberately not claimed
here: audience confusion is fixed by audience
validation, and a DPoP-bound token's holder can still
mint a valid proof — sender constraint does not rescue
a missing `aud` check.

## Notes / honesty checks

- Gating: CVE-2026-150324 needs a local account on a
  shared machine while the victim runs `incus webui`;
  CVE-2026-150331 needs a read-only OpenFGA relation.
  Neither is unauthenticated-remote, and this entry
  does not claim otherwise.
- Retrospective CVE publication: both advisories
  published 2026-11-27; the CVE records published
  2026-12-11. Only pre-7.7.0 deployments are exposed.
- Incus is a Go project; pydpop is a Python library
  with no role in fixing it. Upgrading to 7.7.0 is
  the fix.
- No new issue or report was filed against Incus for
  this piece: the advisories are published and the
  patch is shipped.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
