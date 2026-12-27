# One Hundred Eleven Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

mcp-atlassian, the MCP server bridging AI clients to
Jira and Confluence, disclosed two credential-forwarding
flaws in its attachment-download tools (both in NVD
2026-12-15, fixed before 0.24.1):

- CVE-2026-152952 (CRITICAL 9.3, GHSA-cf68-pxw7-c8fr):
  `confluence_download_attachment` interpolates a
  client-supplied `attachment_id` unvalidated into an
  authenticated URL — `../` sequences reach arbitrary
  Confluence REST paths with the service account's
  Bearer token, bypassing `READ_ONLY_MODE` — and then
  fetches whatever `_links.download` URL the response
  names. Absolute URLs pass through unchanged and the
  session attaches the Bearer token to every host, so
  an attacker-influenced download link receives the
  Confluence PAT.
- CVE-2026-152962 (HIGH 8.7, GHSA-3qhx-3fh4-8w9v):
  the Jira and Confluence attachment functions reuse
  the authenticated session for absolute off-origin
  attachment URLs and retain custom secret headers
  across cross-origin redirects, so influenced
  attachment metadata or a redirect captures the
  `Authorization` or custom secret headers when a
  download tool is invoked.

Sources: NVD CVE-2026-152952 / CVE-2026-152962
(https://nvd.nist.gov/vuln/detail/CVE-2026-152952,
https://nvd.nist.gov/vuln/detail/CVE-2026-152962);
GitHub advisories GHSA-cf68-pxw7-c8fr and
GHSA-3qhx-3fh4-8w9v
(https://github.com/sooperset/mcp-atlassian/security/advisories/GHSA-cf68-pxw7-c8fr,
https://github.com/sooperset/mcp-atlassian/security/advisories/GHSA-3qhx-3fh4-8w9v).

## Why it's DPoP-shaped

The token-misdelivery family, MCP edition — the same
shape as the MCP Inspector's EMA credential forwarding
(series #99) and axios's subdomain redirect (#73), now
inside a tool server: an authenticated HTTP session
with no origin memory presents its credential to
whatever host a response or metadata field names.
Whoever receives the Bearer string can replay it
against the real Jira/Confluence instance with the
service account's full scope.

Where the forwarded credential is an OAuth access
token, sender-constraining changes the outcome: the
captured string cannot be presented without the
holder's proof key, so misdelivery discloses a dead
string. The design lesson generalizes past DPoP
itself — a credential must be bound to its intended
audience and origin, and an MCP tool that fetches
arbitrary URLs must never carry the service credential
along by default.

The honest boundary, and it is a real one: in the
common Server/DC and Cloud API-token deployments the
forwarded credential is a static personal access
token, which DPoP does not bind at all — rotating the
PAT and upgrading past 0.24.1 are the only remedies
there. Sender-constraining protects only OAuth-mode
deployments. The advisories are also conditional:
the download-link leg needs attacker influence over
attachment metadata or a redirect, which the
researchers explicitly did not establish for an
ordinary stock Atlassian uploader.

## Notes / honesty checks

- Both flaws were reproduced against mocks/synthetic
  sessions, not live Atlassian instances; no
  exploitation is reported in the records checked.
- Sibling disclosures the same day were filtered, not
  folded in: CVE-2026-152946 (DNS rebinding, credential
  use in place rather than theft), CVE-2026-152969
  (OAuth callback session fixation — attacker's own
  code, PKCE/state's job), CVE-2026-152931/152932
  (LOW, certificate-validation and session-binding).
- No new issue was filed: the fix is shipped.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
