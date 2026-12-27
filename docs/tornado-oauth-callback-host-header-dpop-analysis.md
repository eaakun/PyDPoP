# One Hundred Twenty-Eight Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

Tornado up to 6.6.1 (fixed in 6.6.2),
GHSA-qg25-9j46-q7p4 published 2026-12-02,
CVE-2026-156148 published to NVD 2026-12-20
(HIGH 7.6 CVSS v4.0 / MEDIUM 6.8 v3.1): the OAuth 1.0a
login helpers built the callback URL from the request's
`Host` header.

`OAuthMixin.authorize_redirect(callback_uri=...)` and
`TwitterMixin.authenticate_redirect(callback_uri=...)`
turned a relative `callback_uri` into an absolute URL
using the `Host` header and signed it into the OAuth
1.0a request token as `oauth_callback`. An attacker
starts a login with a forged `Host`, receives a request
token whose callback is on the attacker's own host
along with the matching `_oauth_request_token` cookie,
and persuades a victim to approve that token at the
provider. The provider sends the verifier to the
attacker, who completes the application's real callback
with their own cookie and is logged in as the victim —
or obtains the victim's access token.

All of these are required: the application passes a
relative `callback_uri`; the OAuth 1.0a provider accepts
a callback supplied with the request rather than only a
registered one (X/Twitter does not); the application
accepts arbitrary `Host` headers (the default unless it
routes by host or sits behind a proxy that rejects
unknown hosts); and the victim approves the consent
screen. OAuth 2 mixins are not affected, since the
application passes the complete `redirect_uri` itself.
The fix raises `ValueError` for a relative or
scheme-relative `callback_uri` with OAuth 1.0a;
workarounds are an absolute callback built from
configuration, or host-restricted routing of the login
handler. Reported by Dickson Wu (SEAL & CertiK).

Sources: GitHub Security Advisory GHSA-qg25-9j46-q7p4
(https://github.com/tornadoweb/tornado/security/advisories/GHSA-qg25-9j46-q7p4);
NVD CVE-2026-156148
(https://nvd.nist.gov/vuln/detail/CVE-2026-156148).

## Why it's DPoP-shaped

This is the authorization-step member of the
token-misdelivery family: the credential material —
here the verifier that completes the login — is
delivered to a destination the attacker chose, because
the destination was derived from attacker-controlled
input (the `Host` header) instead of configuration.
Coral Talk (#121) delivered the access token itself
through a weakly validated `redirectTo`; Tornado
delivers the verifier through a callback the framework
assembled from the request. In both, the flow's
binding to its intended endpoint existed on paper and
not in the code path that mattered.

The honest boundary matters more than usual here:
this is OAuth 1.0a, and DPoP (RFC 9449) is an OAuth 2
mechanism — sender-constraining the resulting access
token would not have saved the victim, because the
attacker completes the flow legitimately and becomes
the token's holder. What transfers is the binding
discipline DPoP embodies, applied one step earlier:
every leg of an authorization flow must be bound to
its initiator and its intended endpoint by values the
attacker cannot supply — a configured callback, a
registered redirect URI, a proof key committed at the
start of the flow — never by headers from the request
being authorized. Python applications still running
OAuth 1.0a mixins should upgrade to 6.6.2 and audit
anywhere a callback or redirect is built from request
data; OAuth 2 applications should treat the same
audit as applying to `redirect_uri` handling, which is
where this series keeps finding the token.

## Notes / honesty checks

- Gating is heavy and stated in the advisory: relative
  `callback_uri`, a provider that accepts request-supplied
  callbacks, arbitrary `Host` acceptance, and victim
  consent. Subclasses on pre-1.0a OAuth 1.0 are unchanged
  by the fix — there the callback travels unsigned, which
  the advisory calls out as the session-fixation flaw
  1.0a was created to fix.
- No exploitation is reported in the advisory checked;
  disclosure lag is noted honestly — GHSA 2026-12-02,
  NVD 2026-12-20.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
