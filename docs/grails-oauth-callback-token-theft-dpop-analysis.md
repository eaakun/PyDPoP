# One Hundred Ten Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

Apache Grails Spring Security REST plugin, disclosed
2026-12-15 (CVE-2026-129108, rated "important" by the
Apache advisory; no CVSS in the NVD record at review
time): when an application configures an OAuth
provider, `/oauth/authenticate/<provider>` accepted
any URL in its `callback` parameter. After the user
completed the provider login, the plugin redirected
the browser to that URL **with a newly issued REST
access token appended**. A crafted link therefore
sends the victim's fresh access token to an
attacker-chosen site, which can then call the
application's REST API as that user.

Fixed in Grails 7.0.18, 7.1.8, 7.2.5 and 8.0.1, which
redirect only to callback origins listed in
`grails.plugin.springsecurity.rest.oauth.allowedCallbackOrigins`.
The pre-ASF `org.grails.plugins:spring-security-rest`
1.2.4 through 7.0.0-M3 line is also affected and will
receive no fix. (Plugin versions bundled with Grails
7.0.14–7.0.17, 7.1.4–7.1.7, 7.2.x up to 7.2.4 and
8.0.0 fail before storing the parameter and are not
affected.)

Sources: NVD CVE-2026-129108
(https://nvd.nist.gov/vuln/detail/CVE-2026-129108);
Apache advisory via oss-security
(http://www.openwall.com/lists/oss-security/2026/12/15/23).

## Why it's DPoP-shaped

The token-misdelivery family in its purest redirect
form — the same shape as Authorizer's unvalidated
`redirect_uri` session-token delivery (series #90)
and platformatic/mcp's OAuth redirect leak (#92):
the authorization server itself hands a working
bearer token to whoever controls the destination
string. No credential is guessed or cracked; the
victim's own login mints the token and the redirect
delivers it.

A sender-constrained token delivered this way is
inert. The attacker site receives the string, but
presenting it at the resource server requires a
DPoP proof signed with the holder's private key,
which never left the legitimate client. The open
redirect still needs its allowlist fix — but with
sender-constraining, the leaked artifact is a dead
string instead of a working credential, and the
"send a link, harvest a token" attack stops paying.

The honest boundary: Grails is a JVM framework, and
the token here is the plugin's own REST access
token, issued after an external OAuth login rather
than by a DPoP-aware authorization server.
Sender-constraining it would require the plugin to
bind issuance to a client proof key — exactly the
control whose absence this series keeps documenting,
but not something a Python library retrofits onto a
Groovy plugin. The fix that matters today is the
upgrade and the `allowedCallbackOrigins` allowlist;
pre-ASF deployments have no fix and should treat the
OAuth callback flow as unsafe.

## Notes / honesty checks

- Gating: the application must configure an OAuth
  provider in the plugin, and the victim must follow
  the crafted link and complete the provider login.
- No exploitation is reported in the records checked.
- A sibling disclosure the same day, CVE-2026-129701
  (encrypted-JWT signature verification), is covered
  separately as series #112.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
