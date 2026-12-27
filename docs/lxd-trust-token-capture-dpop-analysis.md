# One Hundred Twenty-Four Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

Canonical LXD, disclosed 2026-12-18
(CVE-2026-135364 and CVE-2026-135371, both HIGH
8.3): two client flows sent a certificate-add trust
token to an endpoint that was not the one the
operator had approved.

In `lxc remote add` (CVE-2026-135364,
GHSA-9gmg-gmgj-437v), the fingerprint check embedded
in the trust token was skipped whenever the TLS
connection succeeded under the client's CA roots, so
an attacker controlling an endpoint with a CA-valid
certificate could capture the token and register
their own client certificate on the real server. In
`lxd-convert` (CVE-2026-135371, GHSA-56hv-f7cx-cvpm),
the operator approves one server certificate
fingerprint, but the token-bearing reconnect does
not pin it: an on-path attacker serves certificate A
for approval, switches to a distinct self-signed
certificate B for the reconnect, and receives the
trust token and client certificate at B.

The token is a bearer credential: whoever presents
an active certificate-add token to the intended
daemon enrolls their own client certificate, and the
default token is unrestricted — a trusted identity
that can administer the server. Canonical fixed the
Critical/High batch in LXD 6.10.4 LTS (6/candidate,
2026-12-18), with backports to 4.0.18 / 5.0.14 /
5.21.12 to follow.

Sources: NVD CVE-2026-135364 / CVE-2026-135371;
GitHub advisories GHSA-9gmg-gmgj-437v and
GHSA-56hv-f7cx-cvpm (canonical/lxd); Ubuntu Discourse
security advisory, 2026-12-18
(https://discourse.ubuntu.com/t/security-advisory-fixes-available-for-multiple-vulnerabilities-affecting-lxd/93377).

## Why it's DPoP-shaped

The token-misdelivery family, enrollment edition.
The trust token even carries the intended server's
fingerprint — the recipient binding was designed in
— but both flows failed to enforce it at the moment
of delivery, so the bearer string went to whoever
was standing at the address. Capture is enrollment:
the daemon cannot distinguish the operator's client
certificate from the attacker's, because the token
was the whole proof.

That is the exact gap sender-constraining exists to
close, transposed to enrollment: a token bound to
the specific client key it was issued for — proof
of possession at redemption, not just possession of
the string — would be inert in the attacker's hands
even after capture at the wrong endpoint. RFC 9449
DPoP standardizes that binding for OAuth access
tokens; the principle is the same wherever a bearer
string enrolls, authorizes, or impersonates.

The honest boundary: LXD trust tokens are not OAuth
access tokens and no DPoP library retrofits a Go
daemon; the fixes that matter are Canonical's —
enforce the fingerprint on every token-bearing
connection and never let CA validity substitute for
the approved identity. Both attacks also need
position: a CA-valid attacker endpoint or an on-path
certificate switch timed between approval and
reconnect, with the operator running the flow. The
lesson is that binding information inside a token
only counts if the delivery path checks it — and
that a bearer enrollment token converts a transport
mistake into a permanent trusted identity.

## Notes / honesty checks

- Gating: operator runs `lxc remote add` or the
  interactive `lxd-convert` import with a token;
  attacker controls a CA-valid endpoint or the
  network path between approval and reconnect.
  Restricted tokens reduce the resulting access.
- The `lxd-convert` transport proof used a synthetic
  token and stopped at capture; daemon-side redemption
  of a real default token was demonstrated separately.
  No exploitation is reported in the records checked.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
