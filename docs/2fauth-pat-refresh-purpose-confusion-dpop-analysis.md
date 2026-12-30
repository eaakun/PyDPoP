# One Hundred Sixty-Seven Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

CVE-2026-161360, published 2026-12-29, HIGH 8.6:
2FAuth 9.0.1 (fixed in 9.0.2) let holders of
personal access tokens that the deployment had
refused — under an SSO-only lockout — exchange
that token at `POST /oauth/token/refresh` for a
`laravel_token` cookie authenticating as an
unchecked TransientToken. The result was read
and modify access to the owner's 2FA accounts
and secrets: the vault that holds everyone
else's second factors, opened by a credential
the operator had explicitly turned away.

Sources: NVD record for CVE-2026-161360; 2FAuth
advisory GHSA-r66h-vhqv-h27f; fix commit
7b2f59fa.

## Why it's DPoP-shaped

This is token purpose confusion at an exchange
endpoint. A personal access token and a browser
session cookie are different credentials with
different policies — the SSO-only lockout said
the first must not authenticate at all — but the
refresh route treated possession of one as
entitlement to the other, and the minted cookie's
TransientToken skipped the check that would have
caught it. The string was genuine; what it was
*for* was never enforced. Every token exchange
is a place where audience, purpose and policy
must be re-derived, not inherited from the
presented string.

The honest boundary: DPoP does not fix a policy
check that an exchange endpoint forgets to run,
and the attacker here presents their own token,
not a stolen one. Sender-constraining the
session cookie would not have stopped its
minting. What the incident demonstrates is the
design rule the series keeps re-deriving from
real failures: a credential must carry its
intended use in a form the verifier checks, and
exchanging one credential type for another must
re-run the authorization decision for the new
type — otherwise "refused" tokens are merely
tokens that have not yet found the right door.
No exploitation is reported in the sources
checked.

## Notes / honesty checks

- Gating: deployment uses SSO-only lockout
  refusing personal access tokens; attacker holds
  such a token for the account.
- Impact is unusually sensitive: 2FA secrets of
  the account owner.
- Analysis only, no library pitch.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
