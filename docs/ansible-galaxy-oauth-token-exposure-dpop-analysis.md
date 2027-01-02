# One Hundred Seventy-Four Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

Ansible Galaxy, the public registry for
Ansible collections and roles, was
breached through its own import worker.
On 2026-12-07 an attacker uploaded six
throwaway collections in 14 versions
(`exfilpoc`, `exfilprobe` through
`exfilprobe5`). Galaxy's importer ran
`ansible-doc` on each upload, which
imports the collection's Python files —
so attacker code ran inside the import
worker, with the worker's own database,
storage and cluster credentials. The
payloads printed their results into the
import log and failed on purpose; no
external command-and-control was needed,
because Galaxy itself displayed the
output. The import flaw is
CVE-2026-146619 (NVD published
2026-12-31).

Lava Security, which found the intrusion
on 2026-12-26 and reported it to Red Hat
the same day, counts what the logs
exposed: 31 Galaxy API tokens (12 of
them administrators', and an
administrator can publish to any
namespace), 62 users' GitHub OAuth
tokens, the production database
password, an AWS access key pair, the
client secret of Galaxy's GitHub OAuth
application, and four administrator
password hashes. The attacker's code
also enumerated the database: 38,215
user accounts, 6,686 API tokens and
20,432 linked GitHub accounts. Lava
says Galaxy's configuration asked GitHub
for email-address and
organization-membership read access;
StepSecurity, reconstructing the same
uploads from a public mirror, thinks the
tokens were probably limited to public
profiles. That disagreement is
unresolved in the sources checked.

Galaxy went offline on 2026-12-26, the
Ansible community confirmed the incident
on 2026-12-28, and downloads returned in
limited mode on 2026-12-30 with uploads
disabled and every Galaxy API token and
session invalidated. StepSecurity
checked the 1,026 collection versions
published between 2026-12-07 and
2026-12-26 and found no malicious
change, while stating plainly that this
is not an all-clear. No source checked
shows a stolen GitHub token being used.

Sources: Lava Security's technical
write-up (2026-12-29), StepSecurity's
reconstruction, the Ansible community
confirmation, and the NVD record for
CVE-2026-146619.

## Why it's DPoP-shaped

The registry stored its users' GitHub
OAuth tokens as reusable bearer strings,
and a log page turned them into public
text for 19 days. Whoever copied one
held whatever the token could do on
GitHub, from any network, with no
further proof — the string was the
identity. The same held for the 31
Galaxy API tokens, 12 of them able to
publish under any namespace. A
sender-constrained token changes exactly
this step: the exposed string alone
redeems nothing without the holder's
proof key, so a log leak becomes a
rotation chore instead of a credential
handoff. Galaxy's own response proves
the point from the other side — it had
to invalidate every API token and
session, because nothing bound any of
them to a presenter.

The honest boundary: DPoP would not
have stopped the import-worker code
execution, the database and AWS
credential exposure, or a malicious
collection swap using storage access.
The primary fixes are the ones already
taken or advised — stop executing
uploaded code during import
(`run_ansible_doc = False`), revoke the
"Ansible Galaxy" GitHub OAuth grant,
and rotate publishing tokens. Whether
any exposed token was actually replayed
is unknown; no exploitation of the
GitHub tokens is reported in the sources
checked.

## Notes / honesty checks

- The attack is dated 2026-12-07 and was
  disclosed 2026-12-28/29; this entry is
  a catch-up, not a same-day detection.
- Token scope is disputed between Lava
  and StepSecurity; both readings are
  recorded above rather than resolved.
- Analysis only, no library pitch.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
