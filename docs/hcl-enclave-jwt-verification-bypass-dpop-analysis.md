# Sixty-Six Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

Two verifiers that verified nothing, published the same day. On
2026-11-30, NVD published two unrelated CVEs with the same root
cause: the server accepted a token whose signature it never checked,
so anyone could mint any identity.

**HCL Hive Telco Observability (CVE-2026-56476, HIGH 7.5).** An
improper verification of cryptographic signature in the product's
JWT verification flow lets a remote unauthenticated attacker submit
a crafted JWT with the `alg` claim set to `none`, forging
authentication tokens and gaining unauthorized access to the
application. Vector `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`
— network-reachable, low complexity, no privileges, no user
interaction. Affected: version `May-26-V1.2.06.0061` (HCL bulletin
KB0135558). The record names no fixed version; the vendor's stated
remedy is stricter JWT validation — disable the `none` algorithm,
validate the signature algorithm strictly, enforce signature
presence — and update to the latest secure version.

**Enclave OS Mini (CVE-2026-137018, CRITICAL 9.8).** In builds
without the `wasm` cargo feature, `verify_oidc_token` gated JWKS
signature verification on that feature — and under
`#[cfg(not(feature = "wasm"))]` it split the token, base64-decoded
the payload, and parsed it directly. The `iss`, `aud`, and `exp`
checks that followed read from that unverified payload, so they
constrained only what the presenter wrote. A remote unauthenticated
caller mints their own token, sets `sub` and `roles` to anything,
and the vault authorizes from those claims: `ListKeys` authorizes
on `oidc_claims.sub` alone and returns the victim's handle index;
`ExportKey`, `CreateKey`, `UpdatePolicy`, and `IssueApprovalToken`
all authorize from the same claims — and for an exportable key,
that is key material. The `OidcStepUp` condition on `ExportKey` is
no second factor here: it reads `amr`, `iat`, `vault_op`, and
`nonce` from the same unverified claims, so a forged token satisfies
it by asserting `amr: ["webauthn"]`. RA-TLS authenticated the
channel, not the bearer. Affected: base flavour before `v0.25.0`,
vault before `vault-v0.33.0` (wasm builds already verified the
signature and are not affected). Fixed in base `v0.25.0` / vault
`v0.33.0`, commit `da9cf29`. Reported privately on 2026-09-17 as
part of a 20-finding coordinated disclosure (GHSA-322v-xwfj-63cm).

Sources: NVD records for both CVEs; HCL bulletin KB0135558
(https://support.hcl-software.com/csm?id=kb_article&sysparm_article=KB0135558);
Enclave OS Mini advisory GHSA-322v-xwfj-63cm and fix commit
`da9cf29`.

## Why it's DPoP-shaped

The forgery family's twenty-third occurrence, and its second
"verifier that verifies nothing" variant after Kafka #110985 — which
fell back to a non-verifying validator when JWKS was unconfigured.
HCL accepts `alg: none`; Enclave never calls the verifier at all.
Mendix #65 checked the wrong thing (`jti` instead of the
signature); these two check nothing. The mechanism differs, the
economics are identical: when the string is the whole credential,
anyone who can type can be anyone. A sender-constrained token
breaks this shape at the resource server — the forged string alone
does not redeem, because redemption needs the holder's proof key,
which the forger does not have and cannot mint from a payload they
wrote. The patch closes this door; binding makes the next verifier
that checks nothing a non-event.

## Notes / honesty checks

- DPoP does not fix a verifier that does not verify, and it is not
  a substitute for upgrading: HCL to the latest secure version
  (no fixed version named in the record at publication), Enclave
  to base `v0.25.0` / vault `v0.33.0`. The fix is the upgrade;
  DPoP is the depth.
- The `alg: none` shape has a filter history in this series'
  triage log: an obscure embedded device (CIRCUTOR) and a small
  JWT library (react-native-pure-jwt) were both filtered. These
  two are not those: both are live authentication flows in
  deployed products, both carry vendor advisories, both are
  remotely exploitable without credentials, and Enclave's reaches
  export of the key material the vault exists to protect. The
  distinction is product auth bypass versus library permissiveness,
  and it is stated here so the call can be checked.
- Enclave's fix is worth copying: verification is gated on
  `egress`, which carries the JWKS fetcher, and a build without a
  trusted key source now refuses every bearer — fail-closed, the
  same pattern EvalAI and SonicJS adopted in #64.
- Enclave's blast radius is bounded by build flavour: only
  deployments built without the `wasm` feature are affected, but
  that includes the shipped `base` flavour and the
  `enclave-vaults` composition — and every vault running a release
  before `vault-v0.33.0` accepted forged bearers, since the vault
  refuses to boot without OIDC configured.
- Upgrading Enclave does not undo prior access: the advisory tells
  operators to review vault audit logs for `ExportKey` and
  `ListKeys` calls they cannot account for, and to rotate key
  material they cannot rule out as exposed.
- HCL's impact is confidentiality only (C:H/I:N/A:N): the forged
  token reads what the victim's token could read. Do not present
  it as data modification — the vector says otherwise.
- No new issue or PR was filed against either project for this
  piece: HCL's bulletin is the vendor's own, and Enclave's
  advisory and fix are already published. This analysis does not
  disturb anyone.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
