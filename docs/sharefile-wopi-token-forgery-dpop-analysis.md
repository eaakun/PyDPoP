# One Hundred Eight Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

Progress ShareFile Storage Zones Controller — the
customer-managed component that links an on-premises
Windows server to a ShareFile account — did not
sufficiently verify the authenticity of WOPI access
tokens. CVE-2026-133833 (CRITICAL 9.1, CWE-287, NVD
published 2026-12-14): in versions 6.0.0 through 6.0.3,
a remote unauthenticated attacker can forge WOPI
access tokens the service accepts, permitting
unauthorized reading and modification of resources.
WOPI is the protocol Office viewers use to open and
edit documents in place; its access token is the sole
credential on that path, so a forged one is a forged
identity for the document store behind it.

The CVE is one of six in Progress's November 2026
bulletin for Storage Zones Controller 5.x and 6.x
(customer-managed zones), updated 2026-12-14; the
vendor's fixed versions are v5.12.8 and V6.1.x, with a
strong recommendation to move to the latest v6
release. The bulletin notes the six flaws chained
together reach arbitrary file write and possible
remote code execution — but states the forged-token
flaw independently permits unauthorized reading and
modification, no chain required.

Sources: NVD CVE-2026-133833
(https://nvd.nist.gov/vuln/detail/CVE-2026-133833);
Progress ShareFile bulletin
(https://docs.sharefile.com/en-us/sharefile/storage-zones-controller/6-0/security-vulnerability-fix-for-sharefile-storage-zones-controller-5-x-and-6-x-november-2026).

## Why it's DPoP-shaped

The token-forgery family at enterprise altitude: a
verifier that does not actually verify, accepting a
string the attacker manufactured — the same shape as
the Kafka SASL/OAUTHBEARER fallback, the HCL alg:none
acceptance, and the IBM Concert signature bypass
earlier in this series. The missing control is the
same in each: a token whose acceptance requires proof
of possession of a key the issuer bound at issuance
cannot be satisfied by a string the attacker made up.
Forged bearer strings work precisely because the
string is the whole credential.

The honest boundary: WOPI access tokens are not OAuth
access tokens, and DPoP does not repair a verifier
that skips authenticity checks — a deployment that
validates neither signatures nor proofs is broken
either way. The fix is the vendor upgrade to V6.1.x
(or v5.12.8 on the 5.x line). The DPoP lesson is
architectural: document-access tokens handed to
third-party viewers are exactly the credentials that
should be sender-constrained, because they travel
through the most hands.

## Notes / honesty checks

- The bulletin gives no mechanism detail beyond
  "forged tokens"; the CWE mapping (287, improper
  authentication) is from the NVD record. No
  exploitation is reported in the sources checked.
- Sibling CVE-2026-133834 (MEDIUM 5.0, SSRF via
  destinations derived from token data) is part of the
  same bulletin but is not claimed here: the attacker
  already holds a token, and sender-constraining does
  not fix destination validation.
- No new issue or report was filed against Progress
  for this piece: the advisory is published and the
  fixed versions are named.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
