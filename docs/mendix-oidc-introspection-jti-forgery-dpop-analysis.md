# Sixty-Five Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

You don't even need to steal the token — steal its serial number
and you're in. Siemens' Mendix OIDC Provider (CVE-2026-124981,
published 2026-11-27, HIGH 8.7 / CVSS 4.0 9.4 Critical, CWE-347,
Siemens advisory SSA-545865) does not validate the integrity of
JWTs submitted to its Token Introspection endpoint. It matches the
`jti` — the token's unique identifier — against a legitimate token
record and accepts the token. An unauthenticated remote attacker
who learns the `jti` of an active token signs any JWT carrying
that `jti`, and the introspection endpoint accepts it as the
victim's session. No token theft, no private key, no signature
algorithm to break: any JWT plus a known `jti`.

- Affected: the Mendix OIDC Provider module — Mendix 9 compatible
  below V4.3.0, Mendix 10 / 11 compatible below V6.0.0. Fixed in
  V4.3.0 / V6.0.0. Mendix is Siemens' low-code platform, and this
  module is its OIDC identity-provider component — the identity
  layer itself.
- The precondition is real: CVSS marks attack complexity High
  (AC:H, vector `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:N`)
  because obtaining the `jti` is the precondition. The advisory
  does not say how a `jti` leaks — logs, URLs, error echoes are all
  plausible — so this is not a zero-barrier attack, and this piece
  does not present it as one.
- Siemens' own mitigation advice is the DPoP argument in the
  vendor's own words: resource servers should independently verify
  the cryptographic signature of inbound JWTs instead of relying
  on the OIDC Provider's introspection endpoint.

Sources: Siemens SSA-545865
(https://cert-portal.siemens.com/productcert/html/ssa-545865.html);
NVD CVE-2026-124981.

## Why it's DPoP-shaped

The verifier checked the wrong thing. Kafka #110985 fell back to a
non-verifying validator when JWKS was unconfigured — fail-open.
Mendix is the same family with a different mechanism: the
introspection endpoint does check something, just not the signature.
It treats the token's serial number as the token itself. A
sender-constrained token breaks this shape at the resource server:
the string alone is not enough, the number alone is not enough —
without the holder's proof key, the forged JWT does not redeem.
The patch fixes the endpoint; binding makes the next verifier that
checks the wrong thing a non-event.

## Notes / honesty checks

- DPoP does not fix a broken introspection endpoint, and it is not
  a substitute for upgrading to V4.3.0 / V6.0.0. The fix is the
  upgrade; DPoP is the depth.
- The attack precondition is obtaining an active token's `jti`;
  the advisory does not state the leak channel. Do not write
  "unauthenticated takeover" as "zero barrier" — CVSS AC:H is
  stated plainly above.
- This is the OIDC Provider module's problem, not the Mendix
  platform as a whole. The blast radius is deployments using that
  module — do not inflate it to "all Mendix applications".
- Same "the verifier does not verify" family as Kafka #110985, but
  a different mechanism — fail-open versus checking the wrong
  thing. The distinction is stated in the piece so it is not read
  as a repeat.
- The forgery family's twenty-second occurrence, and a new variant:
  the key itself never leaked, and the attacker never touches a
  signature algorithm — the forgery bar is lower than #8 / #9 /
  #20 / #21, short only of one `jti` acquisition channel.
- No new issue or PR was filed for this piece: Siemens already
  fixed the module in V4.3.0 / V6.0.0, and there is nothing to
  contribute upstream. This analysis does not disturb anyone.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
