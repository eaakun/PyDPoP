# Seventy-Five Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

IBM Concert — IBM's AI-driven IT-operations product — could
let a remote attacker bypass security restrictions because it
did not properly verify token signatures (CVE-2026-119356,
CRITICAL 9.1, published 2026-12-03). The CVSS vector is
unambiguous about the exposure: network-reachable, low
complexity, no privileges required, no user interaction
(CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N). A remote,
unauthenticated attacker who can present a token whose
signature the product does not properly check walks past the
control that was supposed to bind the token to its issuer.

The weakness is CWE-345, insufficient verification of data
authenticity — the same class the series has now met four
times in its purest form. Affected versions are IBM Concert
1.0 through 3.0.1.1. The flaw is disclosed in IBM PSIRT
advisory 7297667 (published 2026-11-21, a 62-CVE bulletin
covering the product and its bundled dependencies). No
exploitation in the wild has been confirmed, the CVE is not
in CISA's Known Exploited Vulnerabilities catalog, and its
EPSS score sits at 0.3%.

Sources: IBM Security Bulletin, "Multiple Vulnerabilities in
IBM Concert Software"
(https://www.ibm.com/support/pages/node/7297667); NVD
CVE-2026-119356
(https://nvd.nist.gov/vuln/detail/CVE-2026-119356).

## Why it's DPoP-shaped

The verifier-that-verifies-nothing family, and the forgery
family's twenty-sixth outing. Kafka #110985 was the same
shape — a JWT validator that silently fell back to a
non-verifying implementation when no JWKS endpoint was
configured, so any structurally valid token was accepted.
HCL #66 was the same shape — an `alg:none` JWT forgery in a
live product flow. Enclave, in the same entry, was the same
shape again — an OIDC signature never verified at all, so
anyone could forge `sub` and roles and export vault keys.
IBM Concert is the fourth member of that exact sub-family:
the product accepts a token whose signature it does not
properly verify, so the token's claims are the attacker's to
choose.

A DPoP-bound token is inert in exactly this position — with
one condition, stated honestly below. The forged string
names a token whose use requires a proof signed by the
holder's private key. The attacker can mint the token's
claims, because the verifier lets them; they cannot mint
the proof, because the proof key was never theirs. The
theft — here, the forgery — still happens, and then nothing
happens: the resource server rejects the presentation because
the presenter cannot prove possession. That is the whole
point of sender binding: it is the second check that holds
when the first check is the one that is broken.

## Notes / honesty checks

- This entry is thin on mechanism, and the thinness is part
  of the record. IBM's bulletin gives the flaw in one
  sentence — "improper verification of token signatures" —
  with no detail on which tokens, which verification step, or
  what a forged token reaches. The analysis rests on the
  class (CWE-345), the vector (unauthenticated remote), and
  the score (9.1) — all vendor-stated and NVD-confirmed —
  not on a mechanism the vendor has not described. If IBM
  publishes detail, this record should be updated to cite it.
- No fixed version is confirmed as of 2026-12-03. NVD lists
  none; the IBM bulletin names none in its text; secondary
  trackers confirm no vendor fix is mapped yet. One
  auto-generated tracker lists 3.0.1.1 as "patched", but
  3.0.1.1 is the last *affected* version in NVD's own range
  (1.0 through 3.0.1.1), so that listing is treated as
  unverified and is not repeated here as fact. Upgrade
  guidance is: follow IBM PSIRT advisory 7297667 for the
  patched release.
- The honest boundary, same as Kafka #110985: DPoP does not
  fix a verifier that verifies nothing. If the deployment
  validates neither the token signature nor the DPoP proof,
  a forged token still walks in — sender binding only helps
  where the proof *is* checked. What DPoP changes is the
  economics: a verifier that checks proofs but skips
  signatures still rejects the forgery, because the proof key
  is a second, independent check the attacker cannot fake.
  The primary fix is IBM's patch; the DPoP angle is the
  defence in depth that survives the next verifier bug.
- The rest of IBM PSIRT advisory 7297667 is not part of this
  piece. The bulletin bundles 62 CVEs, most of them
  dependency disclosures in bundled components — including
  the Authlib batch (CVE-2026-114615/114616/114617/114618)
  already covered in the series' pending Authlib analysis,
  plus aiohttp, filelock, and other library flaws. Those are
  not new IBM Concert events and are not re-reported here.
  The other IBM Concert-native items in the bulletin — a
  hard-coded-credentials flaw (CVE-2026-119108, MEDIUM 5.5,
  local attacker) and a weak-cryptography flaw
  (CVE-2026-119355, HIGH 7.5) — are static-credential and
  algorithm-strength classes, not token-theft or token-replay
  classes, and were filtered under the standing classes.
- IBM Concert is not a Python project and this is analysis,
  not a pitch: pydpop is a Python library and has no role in
  fixing Concert. Applying IBM's patch is the fix. What
  carries over is the control shape — a token bound to its
  holder's key survives a verifier that stops verifying — and
  that is the only claim this piece makes about DPoP.
- No new issue or report was filed against IBM for this piece:
  the advisory is published. This analysis does not disturb
  anyone.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
