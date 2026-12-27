# One Hundred Forty-Three Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

Open WebUI, CVE-2026-154674 / GHSA-2vmf-h3vc-w64c
(MEDIUM 6.8; advisory 2026-12-17, CVE in NVD
2026-12-24): versions 0.6.27 through 0.12.3,
fixed in 0.12.4. The direct tool server form's
Verify Connection button sent the signed-in user's
session token to the configured external server in
an Authorization header — even when the user had
selected "No authentication". Saved servers and
in-chat tool calls behaved correctly; only the
Verify path leaked. The receiving server could
then act with the user's Open WebUI permissions,
role included, until the token expired or was
revoked.

Sources: GitHub advisory GHSA-2vmf-h3vc-w64c
(https://github.com/open-webui/open-webui/security/advisories/GHSA-2vmf-h3vc-w64c);
NVD record for CVE-2026-154674.

## Why it's DPoP-shaped

This is the third Open WebUI entry in the series
(#5 postMessage origin, #7 cookie-jar forwarding),
and the third distinct mechanism delivering the
same payload: a session string that any holder can
present. The pattern is not carelessness unique to
one project; it is what happens when "attach the
token" is the default in every code path that
talks to a server, including the one whose entire
purpose is checking a server you do not yet trust,
with authentication explicitly set to none. The
user's stated intent — no authentication — was
overridden by ambient credential attachment.

A sender-bound session token makes the receiving
server's harvest inert: without the browser-held
proof key, the string does not authenticate from
the operator's infrastructure. The Verify button
could then leak the token to every tool server on
the internet and the consequence would be a log
line, not an account.

The honest boundary: preconditions are real. The
user must be an administrator or hold the Direct
Tool Servers permission (off by default), Direct
Integrations must be enabled from 0.11.4, and the
user types the address themselves — no link or
shared chat can trigger a Verify. This is a
social-engineering-assisted leak (a malicious
"try my tool server" guide), not drive-by theft.
Session tokens are also not OAuth access tokens;
binding them needs key custody in the browser,
which is the same engineering problem DPoP solves
for API clients but not a drop-in here. Upgrade to
0.12.4 and rotate sessions for anyone who verified
an untrusted server.

## Notes / honesty checks

- Gating: admin or Direct Tool Servers permission;
  Direct Integrations enabled (0.11.4+); user
  enters the address and clicks Verify.
- Non-Python project: analysis only.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
