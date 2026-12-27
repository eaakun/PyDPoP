# One Hundred Forty Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

dlt, CVE-2026-158900, published 2026-12-23
(HIGH 8.2): the Python data-loading library
through 1.34.0 contains a server-side request
forgery in `BaseNextUrlPaginator.update_request()`.
The paginator follows the `next` URL from an API
response without validating it, and re-applies the
client's credentials — bearer token, API key, or
basic auth — to whatever host that URL names. An
attacker who controls an API response (a compromised
or malicious source, a poisoned page in a feed) can
point `next` at their own host and harvest the
credential, or at an internal metadata service.
No fixed version is named in the record checked.

Sources: NVD record for CVE-2026-158900;
VulnCheck advisory
(https://www.vulncheck.com/advisories/dlt-through-1.34.0-credential-leak-and-ssrf-via-rest-client-paginators);
code reference
(https://github.com/dlt-hub/dlt/blob/1.34.0/dlt/sources/helpers/rest_client/paginators.py#L639-L658).

## Why it's DPoP-shaped

Entry #127 was Snipe-IT's pagination `next` URL
carrying a bearer token to an attacker host; three
days later the same shape surfaces in the client
library layer. Pagination is where HTTP clients
stop thinking of themselves as credential holders:
the first request is configured and reviewed, the
fiftieth is whatever the server said. Any control
that only validates the initial URL — allowlists,
redirect policies, header stripping on cross-origin
redirects — is bypassed by a client that treats a
response body field as a new instruction and
re-attaches credentials by default.

Sender-constraining changes what the attacker's
host harvests. A DPoP-bound access token delivered
to the wrong host cannot be replayed against the
real API without the pipeline's proof key, and a
proof minted for the paginated request binds its
method and target URI, so it does not transplant.
Static API keys and basic credentials in the same
client get no such protection — dlt sources use
all three, and only the OAuth bearer path benefits.

The honest boundary: the fix is origin validation
on `next` URLs (same-origin by default, explicit
opt-in for cross-origin), and DPoP does not provide
it; the SSRF half of this CVE — reaching internal
metadata services — is untouched by token binding.
No exploitation is reported in the sources checked.

## Notes / honesty checks

- Gating: attacker must control or influence an API
  response the pipeline paginates; the credential
  must be configured on the REST client.
- Python project: for OAuth-authenticated sources,
  sender-bound tokens (e.g. via pydpop) make this
  class of misdelivery inert; static keys remain
  exactly as exposed as before.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
