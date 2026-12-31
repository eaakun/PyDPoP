# One Hundred Seventy-One Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

CVE-2026-162661, published 2026-12-30, HIGH
8.3 (CVSS v4.0; the vendor rates it Medium):
SonicloudTech mouse-mcp 0.1.0 before 0.1.2
connected its `sinicloud` streaming speech
provider to an unencrypted `ws://` WebSocket
and accepted any `ws://` URL. Live microphone
audio and a two-hour access token
(`X-SC-Authorization`) travelled in clear text,
so an attacker on the network path — the
vendor's own example is the same open Wi-Fi —
could capture the token and the dictated
speech, or alter the transcription typed into
the focused window. Fixed in v0.1.2: the
default endpoint is now `wss://`, plaintext is
allowed only for loopback, and legacy plaintext
URLs in existing config files are upgraded
automatically.

Sources: NVD record for CVE-2026-162661;
SonicloudTech/mouse-mcp v0.1.2 release notes
(advisory UMOUSE-MCP-2026-001); fix commit
a7ded93ecc08ab377c7ff72d64c7debcee48460a.

## Why it's DPoP-shaped

An MCP server handed a bearer access token to
the network in clear text, and the token's
two-hour lifetime made the capture window
generous: whoever copied the string could
present it as the user until it expired, from
anywhere. That is the cleartext-token class
the series has met before in MCP tooling, and
the economics are the same — sender-constraining
the token would not have encrypted the audio,
but the captured string alone would not have
been redeemable without the proof key, turning
a credential theft into a mere eavesdropping
incident.

The honest boundary: DPoP does not fix
cleartext transport; TLS (`wss://`) is the
primary fix and is what v0.1.2 ships. Affected
scope is also narrow: the v0.1.0 ZIP and
Windows source builds of v0.1.0/v0.1.1 using
the `sinicloud` provider; the MCPB build and
local providers were not affected. No
exploitation is reported in the sources
checked.

## Notes / honesty checks

- MCP-ecosystem incident; severity differs
  between NVD (HIGH 8.3 v4.0) and the vendor
  (Medium) — both recorded.
- Analysis only, no library pitch.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
