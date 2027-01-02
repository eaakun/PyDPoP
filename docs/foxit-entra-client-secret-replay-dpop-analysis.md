# One Hundred Seventy-Six Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

Foxit's Admin Console held, for each
enterprise customer, the integration
credentials the customer had pasted into
it — including Microsoft Entra ID client
secrets for directory synchronization,
created in the customer's own tenant and
handed to Foxit so its service could
read users and groups through Microsoft
Graph. A cross-tenant authorization
vulnerability in Admin Console let
attackers reach other customers'
integration settings and credentials,
SAML SSO material among them. Foxit
detected unusual activity on 2026-12-29,
shipped an emergency hotfix on
2026-12-30, and disclosed on 2026-12-31,
linking the incident to unauthorized
activity as early as 2026-11-24. No CVE
has been assigned to the flaw, and Foxit
says it found no evidence connecting it
to its earlier advisories.

The stolen secrets outlived the hotfix.
Huntress observed a single IP address
signing in with client secrets to Foxit
applications across 100 Entra tenants —
591 sign-ins in 16 minutes on 2026-12-31
(07:18–07:34 UTC), after the hotfix —
requesting tokens for Microsoft Graph,
Azure Resource Manager, Key Vault,
Storage, Cognitive Services, Machine
Learning and Exchange Online. Foxit's
advisory is explicit that the hotfix
does not revoke existing credentials:
every Admin Console customer must delete
the Foxit directory-sync client secret in
its own tenant, including older and
replacement secrets, whether or not it
sees suspicious activity, and must not
create a new one until Foxit confirms it
is safe. Foxit has not published a total
count of affected customers, and says it
has found no evidence of data
exfiltration so far.

Sources: Foxit's 2026-12-31 security
advisory, Huntress's observations as
reported by The Hacker News, and the
Cloud Security Alliance research note.

## Why it's DPoP-shaped

A client secret is a bearer string with
a longer life: whoever presents it is
the application, from any network, with
no proof of possession beyond the string
itself. That is why closing the
Admin Console hole changed nothing for
the credentials already taken — they
kept working in 100 tenants until each
customer deleted them by hand. The
sender-constraining direction for
workload credentials is the same one
this series tracks for tokens: bind the
credential to a presenter that cannot be
copied out of a vendor's database —
certificate or federated workload
identity instead of a pasteable secret —
so that reading the vendor's store does
not yield a credential that redeems
anywhere else. The CSA note counts this
as at least the third vendor-held Entra
credential case in about two months,
after ConnectWise Cloud Backup and
Ivanti ITSM; the pattern is the storage
of reusable strings, not any one vendor.

The honest boundary: DPoP itself does
not govern Entra client secrets, and a
private key stored the same way in the
same console could be stolen the same
way — the binding has to be to a
non-exportable workload identity, not
merely to a different string. The
primary fixes remain Foxit's: delete the
secrets, audit service-principal
sign-ins, and review each application's
permissions, treating any Azure role,
mail or write permission as a priority
investigation. Token requests alone do
not prove data was read.

## Notes / honesty checks

- Sign-in figures (591 across 100 tenants;
  400 attempts and 237 successful logins
  in Huntress's own fleet) are Huntress's,
  via The Hacker News; Foxit has not
  published its own totals.
- The 2026-11-24 date is linked
  reconnaissance activity, not a confirmed
  theft date.
- Analysis only, no library pitch.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
