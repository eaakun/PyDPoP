# One Hundred Three Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

FOSSBilling — the open-source billing platform — let a
staff member with only the `client:export` permission
extract reusable client API tokens through CSV export.
CVE-2026-103924 (HIGH 8.4, NVD published 2026-12-11,
GHSA-7g99-jmf3-w4gx, fixed in 0.8.6): the
`/api/admin/client/export_csv` endpoint forwarded
attacker-selected headers to the service layer, whose
filter tested `pass` and `salt` as associative keys
while the framework supplied a numeric headers array —
and never filtered `api_token` at all. A staff member
without `client:view` or `client:manage_api_keys` could
export password hashes, salts, and active API tokens for
arbitrary clients in one CSV, then replay the tokens
against `/api/client/*` to act as those clients.
Affects FOSSBilling 0.4.0 through 0.8.5.

The permission boundary existed. The export path walked
around it carrying the one column that turns a spreadsheet
into a set of live identities.

Sources: NVD CVE-2026-103924
(https://nvd.nist.gov/vuln/detail/CVE-2026-103924);
GitHub advisory GHSA-7g99-jmf3-w4gx
(https://github.com/FOSSBilling/FOSSBilling/security/advisories/GHSA-7g99-jmf3-w4gx).

## Why it's DPoP-shaped

The stored-token disclosure family: credentials at rest,
readable through a feature by a lower-privileged insider,
replayable at the victim's privilege. A sender-bound
client API token in the exported CSV is inert — the
staff member holds the string, not the client's proof
key, and `/api/client/*` would reject presentation
without proof of possession. The export still leaks
hashes; it stops leaking identities.

The honest boundary: FOSSBilling API tokens are not
RFC 9449 OAuth access tokens, and DPoP does not fix a
broken column filter or protect the exported password
hashes. The fix is the one 0.8.6 ships: enforce the
permission boundary on the export path and never export
credential columns. Rotating client API tokens after
upgrading is the cleanup.

## Notes / honesty checks

- Gating: the attacker needs a staff account with
  `client:export`. Insider-adjacent theft, not
  unauthenticated, and this entry does not claim
  otherwise.
- Retrospective CVE publication: the advisory published
  2026-09-11 and the fix shipped in 0.8.6; the CVE
  record only published 2026-12-11. Only pre-0.8.6
  deployments are still exposed. Two sibling FOSSBilling
  flaws in the same NVD batch (sessions surviving token
  rotation and password change) are revocation-semantics
  bugs and are not claimed here.
- FOSSBilling is a PHP project; pydpop is a Python
  library with no role in fixing it. Upgrading to 0.8.6
  is the fix.
- No new issue or report was filed against FOSSBilling
  for this piece: the advisory is published and the
  patch is shipped.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
