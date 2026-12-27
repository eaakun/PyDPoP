# One Hundred Fifty-One Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

Huginn, CVE-2026-159645 (HIGH 8.6) and
CVE-2026-159647 (HIGH 7.4), published 2026-12-25,
fixed in 2026.12.25. Two token paths in one
release. First, `WebhookAgent#receive_web_request`
copied Cookie and Authorization headers into event
payloads: an authenticated attacker creates a
GET-accepting WebhookAgent that records the Cookie
header, lures an administrator to its URL, and
captures the admin's session cookie for account
takeover. Second, `Agent#validate_service_ownership`
let authenticated users bind Agents to nonexistent
Service IDs with no ownership check; when a
victim's private OAuth Service later receives that
ID, the attacker's Agent uses the victim's OAuth
token to read or publish data.

Sources: NVD records for CVE-2026-159645 and
CVE-2026-159647; Huginn advisories
GHSA-4p82-qhhj-6f7p and GHSA-xhjh-ggjr-qj4w;
Huginn release v2026.12.25
(https://github.com/huginn/huginn/releases/tag/v2026.12.25).

## Why it's DPoP-shaped

One flaw steals a bearer string, the other
pre-positions a claim on someone else's. The
session-cookie capture is the classic replay
shape: the cookie is the identity, whoever
presents it is the admin, and the capture channel
is the application's own event system faithfully
recording headers it should have stripped. The
dangling Service binding is subtler — no token is
copied at all; the attacker arranges for the
system to hand them the *use* of a token that will
exist later, which is why ownership validation has
to happen at bind time, not at use time.

The honest boundary: sender-constraining an OAuth
token to Huginn's own key would not stop Huginn
itself from using that token on the attacker's
behalf — the confused deputy is the legitimate
holder. What binding does stop is the first flaw's
economics applied to API tokens: a captured string
that only its holder's key can present cannot be
replayed from the attacker's machine. Session
cookies are outside DPoP's scope. The fixes are
header stripping and bind-time ownership checks;
binding is what makes the next captured token a
non-event. No exploitation is reported in the
sources checked.

## Notes / honesty checks

- Gating: both flaws need an authenticated
  account; the cookie capture also needs an admin
  to visit the webhook URL, and the Service
  binding needs the victim's Service to later
  receive the pre-claimed ID.
- Ruby project: analysis only, no library pitch.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
