# Ninety-Nine Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

The official MCP Inspector's Enterprise Managed
Authorization (EMA / SEP-990) pipeline bypassed the
hardened transport guards in `@modelcontextprotocol/client`
and introduced three credential-exposure weaknesses
(GHSA-29xf-gpc8-j9v3, MEDIUM, published 2026-12-11,
affects `@modelcontextprotocol/inspector` 2.0.0 through
2.18.0, fixed in 2.19.0; no CVE assigned):

1. **Cross-origin redirect credential forwarding.** The
   token-request helper used raw `fetch` with default
   redirect following. A 307/308 redirect from a token
   endpoint to another origin replays the form body —
   `client_secret`, signed `private_key_jwt`
   `client_assertion`, the ID-JAG `assertion`, and/or a
   `refresh_token` — to the redirect target. The hardened
   client sets `redirect: "manual"` and rejects
   cross-origin redirects; Inspector's EMA path did not.
2. **Plaintext token endpoints accepted.** Discovered
   `token_endpoint` URLs got no `https:` enforcement, so
   non-loopback `http://` endpoints from authorization
   server metadata were used as-is.
3. **No issuer pinning.** Pre-configured resource
   credentials were sent to an authorization server
   derived from the MCP server's protected-resource
   metadata, with no `expectedIssuer` check tying them
   to the issuer they were configured for.

Each weakness alone leaks credential material to a party
the user never chose; together they mean a malicious or
compromised MCP server could steer Inspector's EMA flow
into handing its refresh token and client credentials to
an attacker-controlled endpoint.

Sources: GitHub advisory GHSA-29xf-gpc8-j9v3
(https://github.com/modelcontextprotocol/inspector/security/advisories/GHSA-29xf-gpc8-j9v3).

## Why it's DPoP-shaped

This is the MCP ecosystem's own reference tooling
repeating the series' core shape: bearer credential
material — above all the refresh token — transmitted to
a destination that was never verified as its audience.
A DPoP-bound refresh/access token forwarded cross-origin
or captured over plaintext HTTP is inert without the
client's proof key; the redirect target receives a
string it cannot redeem. Sender constraint is precisely
the control that survives a transport layer making
destination mistakes, because it moves the check from
"did we send it to the right place?" to "can the
presenter prove it is the holder?"

The honest boundary: DPoP does not protect the static
`client_secret`, and a `private_key_jwt` assertion is
already a proof — its capture is bounded by expiry and
audience, which is why issuer pinning matters. Nor does
DPoP fix redirect following or plaintext endpoints. The
fix is the one 2.19.0 ships: route EMA through the
hardened transport guards — manual redirects, HTTPS
enforcement, issuer pinning. DPoP is the backstop for
the token material when a future client gets the
destination wrong again.

## Notes / honesty checks

- Severity is MEDIUM and exploitation needs a malicious
  or compromised MCP server / authorization endpoint in
  the EMA flow; this entry does not claim unauthenticated
  remote theft from arbitrary Inspector users.
- Fresh disclosure: advisory published 2026-12-11 with
  2.19.0 as the patched version. Two sibling Inspector
  advisories the same day (sandboxed-view tool
  authorization, XML quadratic rendering) and an
  OAuth-clear revocation skip are not token-theft shaped
  and are not covered here.
- Inspector is TypeScript; pydpop is a Python library
  with no role in fixing it. Upgrading to 2.19.0 is
  the fix.
- No new issue or report was filed against Inspector
  for this piece: the advisory is published and the
  patch is shipped.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
