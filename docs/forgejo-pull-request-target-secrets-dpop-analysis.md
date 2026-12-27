# One Hundred Forty-Five Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

Forgejo, CVE-2026-159194, published 2026-12-24
(CRITICAL 9.9): Forgejo before 15.0.15 and 16.x
before 17.0.5 allows execution of an
attacker-supplied workflow with a
`pull_request_target` event — the event that runs
in the base repository's context, with access to
repository secrets — because a pull request can
be created with an unintended Git reference as
its base branch. The record states this was
exploited in the wild in December 2026.
Belgium's CCB issued a patch-immediately warning;
fixed in 15.0.15 and 17.0.5.

Sources: NVD record for CVE-2026-159194;
Forgejo release notes
(https://codeberg.org/forgejo/forgejo/src/branch/forgejo/release-notes-published/15.0.15.md);
Forgejo security announcement
(https://codeberg.org/forgejo/security-announcements/issues/66);
CCB advisory
(https://ccb.belgium.be/advisories/warning-critical-vulnerability-forgejo-exploited-wild-patch-immediately).

## Why it's DPoP-shaped

`pull_request_target` is the CI world's bearer
token: a workflow definition supplied by an
untrusted fork, executed with the base
repository's secrets, on the theory that the
trigger event proves maintainer intent. The
whole control rests on which reference the pull
request claims as its base — a string the
attacker got to choose. When that string could
name an unintended reference, untrusted code
inherited trusted credentials, and every secret
in the repository became a string an outsider
could print.

This is the same economics as the rest of this
series, one layer up. Repository secrets are
long-lived bearer strings; a workflow that can
read them can exfiltrate them verbatim, and
they replay from anywhere until rotated. The
defense that survives a trigger-confusion bug
is credentials that are short-lived, scoped to
the job, and bound to the workload presenting
them — the sender-constrained pattern applied
to CI identity rather than to a user session.

The honest boundary: DPoP itself does not fix
Forgejo, and an OAuth access token is not what
leaked here. The patch — validating the base
reference — is the fix, and secret rotation is
the remediation for exposed repositories. What
this entry documents is the recurring shape:
authority granted on the strength of an
attacker-influenced string, with bearer secrets
as the payload.

## Notes / honesty checks

- Exploitation in the wild is stated in the NVD
  record and the CCB warning; this is a real
  incident, not a theoretical class.
- Gating: the instance must run Forgejo Actions
  with `pull_request_target` workflows and
  repository secrets reachable from them.
- Non-Python project: analysis only, no library
  pitch.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
