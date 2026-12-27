# One Hundred Twenty-Five Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

1Password's root-cause report on its November 2026
security incident, published 2026-12-17 (initial
disclosure 2026-11-25; BleepingComputer coverage
2026-12-18): a fake recruiter's "live coding
challenge" put malicious code on a developer's
personal computer on November 14. The threat actor
pivoted over an established SSH connection to the
developer's corporate Linux device — which lacked
the full security-tooling stack — and stole their
GitHub CLI OAuth token for 1Password's internal
GitHub organization sometime between November 14
and 17.

The stolen string was then simply *used*, from the
attacker's own infrastructure: on November 17 it
downloaded 1Password's private repositories
(including, per reporting, CI/CD secrets and GitHub
App private keys); on November 19 the actor pushed
malicious code and tagged it as a release, weak tag
protection let it through without approval, and the
release pipeline deployed it to a production backend
service. That service downloaded a subset of rows
from two database tables in the US environment
(names, emails, account/user IDs, SRP verifiers and
parameters, invitation/recovery verification tokens,
file references). Responders rolled the service back
24 minutes after it went live, disabled the
compromised account, revoked the stolen token, and
rotated exposed secrets. 1Password reports no
evidence that vault data was accessed or downloaded,
and the downloaded data cannot sign anyone into an
account or vault. CrowdStrike validation was still
ongoing at publication.

Sources: 1Password, "November 2026 Security
Incident: Root Cause"
(https://1pstage.com/blog/security-incident-root-cause-remediation-nov-2026);
BleepingComputer, 2026-12-18
(https://www.bleepingcomputer.com/news/security/1password-links-november-security-breach-to-fake-job-interview/).

## Why it's DPoP-shaped

This is entry #15 (LiteLLM) replayed at a password
manager: stolen GitHub CLI OAuth tokens, replayed
off-device, converted into release-pipeline
authority. The chain has three links — endpoint
compromise, a bearer string that works from any
network once copied, and a pipeline that trusted a
tag. 1Password's own remediation closes links one
and three (inbound remote access blocked, partially
managed Linux blocked, only approved automation can
create release tags, publishing credentials issued
per job to reviewed code only). Link two is the one
this series exists for: nothing about the token
itself distinguished the developer's device from the
attacker's.

GitHub moved on link two the same week: from GitHub
CLI 2.108 (changelog 2026-12-16), new `gh auth
login` sign-ins get short-lived expiring OAuth
tokens by default instead of non-expiring ones.
Expiry shrinks the window — but note the timeline
here: stolen by November 17, used November 17 and
19. An expiring access token whose refresh token
sits in the same credential store is stolen as a
pair, and the pair refreshes just as happily for the
thief. Expiry bounds a *leaked* token; it does not
bind a *stolen* one to its holder.

Sender-constraining is that binding. A CLI token
bound to a proof-of-possession key — the pattern
RFC 9449 DPoP standardizes for OAuth access tokens,
with the private key in the OS keychain or a secure
enclave — would have made the exfiltrated string
inert on the attacker's infrastructure: cloning
private repositories on November 17 would require
signing with a key that never left the developer's
device. The theft becomes a logged non-event instead
of source code, CI secrets, and a production deploy.

The honest boundary: the attacker had a live path
*onto* the corporate device, not just a copied
string. While that access lasted, a determined actor
could try to use the credential in place — invoke
the CLI or the key where it sits — which
sender-constraining does not prevent; it prevents
the token from becoming portable, durable,
off-device authority after the pivot closes, which
is exactly how it was used here (November 17 and 19,
from elsewhere). DPoP also only helps where the
issuer supports sender-constrained tokens: GitHub
CLI tokens are not DPoP-bound today, so this is a
design lesson for token issuers and CLI credential
stores, not a claim that any Python library would
have retrofitted 1Password's GitHub organization.
And none of it substitutes for the fixes 1Password
actually shipped — endpoint tooling, tag protection,
and per-job publishing credentials are load-bearing
regardless of token type.

## Notes / honesty checks

- Dates: incident November 14–19, 2026; first
  disclosure November 25; root-cause report December
  17. This entry is written December 20 on the
  root-cause publication, not on a fresh breach.
- "Used from the attacker's own infrastructure" and
  the November 17/19 use pattern are as reported by
  1Password and BleepingComputer; the technical
  analysis's finer timestamps were not independently
  re-verified here.
- No vault data accessed, per 1Password's log review;
  CrowdStrike validation ongoing at publication, so
  conclusions may be updated by the vendor.
- The GitHub CLI expiring-token default (2.108,
  2026-12-16) applies to new sign-ins only; existing
  credentials are unchanged until re-login
  (https://blog.github.com/changelog/2026-12-16-github-cli-expiring-tokens-by-default-for-new-logins-ga/).

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
