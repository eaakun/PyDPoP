# One Hundred Seventy-Two Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

CVE-2026-162908, published by NVD on
2026-12-31, HIGH 8.5 (CVSS v4.0): Weaviate
before 1.39.3 did not validate the
`apiEndpoint` setting of its
text2vec-google, multi2vec-google and
generative-google modules. The value was
used directly as the host of outbound
Vertex AI / Gemini requests, and the
operator's Google credential was attached
unconditionally as a bearer token. A user
with schema-write access could set
`apiEndpoint` in a class's moduleConfig;
a user with only query access could supply
it as an inline parameter in a
generative-google GraphQL request. Either
way the server sent the Google API key —
or, when `USE_GOOGLE_AUTH` was enabled, a
cloud-platform-scoped GCP OAuth2 access
token — to an attacker-controlled host.
The baseURL validation already added for
other providers did not cover this field.

Sources: NVD record for CVE-2026-162908;
weaviate/weaviate PR #12961 ("security:
restrict Google module apiEndpoint, region
and location to Google API hosts");
release v1.39.3.

## Why it's DPoP-shaped

This is the series' textbook misdelivery
shape, with the destination field left
unvalidated: a privileged server holds a
broadly scoped credential, a low-privilege
caller chooses where requests go, and the
credential rides along as a plain string.
Whoever receives it can replay it against
Google's APIs within its scope — in the
OAuth2 case, cloud-platform scope — until
it expires or is revoked. A
sender-constrained access token would not
have stopped Weaviate from sending it, but
the string arriving at the attacker's host
would have been inert without the proof
key held by the legitimate client. The
theft would have produced a log line, not
cloud access.

The honest boundary: DPoP does not fix a
missing destination allowlist, and it does
not protect a static API key at all — the
API-key variant of this bug needs the
endpoint validation regardless. The primary
fix is exactly what PR #12961 shipped:
restrict the endpoint to Google API hosts.
Gating: the attacker needs schema-write
access, or query access with the
generative-google module in use, and the
operator must have configured a Google
credential. No exploitation is reported in
the sources checked.

## Notes / honesty checks

- The fix release (v1.39.3) predates the
  NVD publication date in the sources
  checked; this is a disclosure-lag
  write-up of a patched flaw, not a live
  fire. Operators on older versions should
  still upgrade and rotate any Google
  credential that may have been sent to a
  non-Google endpoint.
- Analysis only, no library pitch.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
