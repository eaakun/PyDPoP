# One Hundred Six Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

OpenEMR's one-time patient-portal tokens were not
one-time. CVE-2026-150666 (HIGH 8.3, NVD published
2026-12-12; GHSA-xg3m-9pfq-c8r6; fixed in 8.4.0): the
`OneTimeAuth` component stores `enforce_onetime_use`
and `max_access_count` policy flags on each token — and
the consumption path never reads them, never deletes
the token, never revokes it. Anyone who obtains a used
`service_auth` token — from email, Referer headers,
server logs, or browser history — can resubmit it to
`/portal/index.php` until expiry, minting a fresh
patient-portal session each time, with the patient's
PHI behind it. In the FaxSMS invoice flow the caller
explicitly sets `enforce_onetime_use=true` with a
14-day expiry; the flag is ignored, so the "one-time"
link works for two weeks. The advisory also documents
an unthrottled 6-digit PIN check (151,200 permutations,
no lockout) for the invoice variant.

Sources: NVD CVE-2026-150666
(https://nvd.nist.gov/vuln/detail/CVE-2026-150666);
GitHub advisory GHSA-xg3m-9pfq-c8r6
(https://github.com/openemr/openemr/security/advisories/GHSA-xg3m-9pfq-c8r6).

## Why it's DPoP-shaped

The purest replay shape in the series: a bearer string
in a URL, captured once, presented by anyone, any
number of times, for its full lifetime — the exact
failure sender-constrained tokens exist to make
worthless. A proof-of-possession-bound portal token
leaked through a Referer header or a log file would be
a dead string; here it is a two-week master key to a
medical record. Even without DPoP, the missing control
is the same idea in miniature: consume the token at
first use, atomically, the way a `jti` replay cache
consumes a proof.

The honest boundary: OpenEMR is a PHP project and the
token is a portal login link, not an OAuth access
token — pydpop has no role in fixing it, and DPoP does
not repair a consumption path that ignores its own
policy flags. The fix is 8.4.0: enforce the flags,
delete on use, throttle the PIN.

## Notes / honesty checks

- Retrospective disclosure: the GitHub advisory was
  published 2026-09-13 (under CVE-2026-124445); the
  NVD record CVE-2026-150666 landed 2026-12-12. The
  advisory reports end-to-end reproduction against a
  stock instance, PHI exposure included.
- Gating: the attacker must first capture a valid
  token; PIN-less flows (telehealth invite, document
  signing, standard portal login) need nothing else,
  the invoice flow additionally needs the PIN — which
  travels in the same message as the token.
- No new issue or report was filed against OpenEMR
  for this piece: the advisory is published and the
  patch is shipped.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
