# One Hundred Fifty Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

modelcontextprotocol/servers, GHSA-wmqp-mjqx-wrvr,
published 2026-12-25 (HIGH; the advisory notes a
local CVSS 4.0 score of 8.2 for opt-in
unauthenticated Streamable HTTP deployments):
the git MCP server (`mcp-server-git`, affected
<= 2026.12.18, patched in 2026.12.25) returned
raw git / GitPython error strings to the MCP tool
caller without passing them through the URL
redaction that the `git_remote` tool already
applied. In a partial clone whose lazy fetch
fails, a credential placed in the username
segment (`https://TOKEN@host/repo.git`) or in
the query/fragment of `remote.*.url` was echoed
verbatim into the tool error — that is, into the
client and model context. The reporter verified
the leak on both stdio and Streamable HTTP and
replayed an extracted token against a local
Basic-auth git repository.

Sources: GitHub Security Advisory
GHSA-wmqp-mjqx-wrvr
(https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-wmqp-mjqx-wrvr).

## Why it's DPoP-shaped

The redaction existed; it just guarded one door.
`git_remote` output was scrubbed, while the error
channel — the path every failing tool call takes
— was not. That is the recurring shape of this
series in a new place: the credential is a bearer
string, it sits in a URL, and any subsystem that
copies strings around (logs, errors, traces, and
now model context) becomes a theft channel. MCP
makes the last step worse, because tool errors
are routinely fed to a model and persisted in
transcripts, where a leaked PAT outlives the
session that leaked it.

The honest boundary: a git personal access token
in a remote URL is not an OAuth access token, and
DPoP cannot bind it or redact it. The fix is the
patch — scrub every URL-bearing string on every
return path, errors included — plus not embedding
long-lived tokens in remote URLs at all (credential
helpers and short-lived, scoped tokens exist for
this). Where the upstream credential is an OAuth
token, sender-constraining is what makes a leaked
string worthless to whoever reads the transcript;
here, the lesson is narrower and still sharp: in
an MCP server, the error message is a credential
channel, and it must be treated like one.

## Notes / honesty checks

- Gating: partial clone, failing lazy fetch, and a
  credential in the username segment or
  query/fragment; password-form userinfo was
  already masked by git itself. Network reachability
  needs the opt-in HTTP transport.
- Python project, official MCP reference server:
  analysis in the series' usual form; the patched
  release is 2026.12.25.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
