# Eighty-Six Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

Psono — the open-source password manager — shipped three
ways for an attacker to walk away with a victim's SSO login
token, and all three end at the same exchange: whoever
presents the token identifier, with a session public key of
their own choosing, gets the session. CVE-2026-147394
(HIGH 8.1) and CVE-2026-147395 (HIGH 8.1) affect Psono
Server Enterprise Edition through 7.4.3; CVE-2026-147393
(HIGH 7.1) affects the Psono Android app 1.6.1 through
3.3.3. All published 2026-12-08.

The server flaws are return-URL validation failures. In
the SAML flow, arbitrary `return_to_url` values were
accepted at login initiation and the returned RelayState
was used as the redirect destination without an allowlist;
after a valid SAML response, the server appended a freshly
generated `saml_token_id` to that destination. In the OIDC
flow, the server unconditionally appended `WEB_CLIENT_URL`
to each provider's allowed redirect URLs — and when that
variable was empty, the prefix check accepted every
`return_to_url`, because every string starts with an empty
string. The callback then appended the login token's
identifier to the stored URL without revalidating it. An
unauthenticated attacker prepares a login link, the victim
authenticates at their real identity provider, and the
victim's login credential is delivered to the attacker's
server. For server-managed accounts, that credential can
enable account and vault access through the normal
activation flow.

The Android flaw is the mobile cousin: SAML and OIDC
callbacks arrived through the custom `com.psono.psono` URI
scheme, which Android does not reserve for one app. Another
installed application could register the same scheme,
receive the callback containing the victim's valid SSO
token identifier, and redeem it.

The sentence that matters is in both server advisories:
the token exchange accepted a caller-generated session
public key **without binding redemption to the browser
that authenticated**. The identifier is a bearer string;
whoever holds it, and supplies any keypair, becomes the
session.

Sources: NVD CVE-2026-147393, CVE-2026-147394,
CVE-2026-147395 (https://nvd.nist.gov/vuln/detail/CVE-2026-147393,
https://nvd.nist.gov/vuln/detail/CVE-2026-147394,
https://nvd.nist.gov/vuln/detail/CVE-2026-147395);
vendor advisories
(https://gitlab.com/esaqa/esaqa/security-advisories/-/blob/master/advisories/CVE-2026-147393.md,
https://gitlab.com/esaqa/esaqa/security-advisories/-/blob/master/advisories/CVE-2026-147394.md,
https://gitlab.com/esaqa/esaqa/security-advisories/-/blob/master/advisories/CVE-2026-147395.md).

## Why it's DPoP-shaped

The stolen-session-credential replay family, tenth outing
— and the cleanest statement of the missing control this
series has seen, because Psono's design already contains
half of it. The exchange binds the resulting session to a
public key; it just binds it to *whoever shows up*. A
sender-constrained redemption — the token identifier issued
bound to the key of the browser or app that started the
flow, redeemable only with a proof from that key — makes
every one of these leaks a non-event: the identifier
arriving at the attacker's server, or in a squatting
Android app, cannot be redeemed without the initiator's
private key. That is exactly the DPoP shape (RFC 9449):
possession of the string is not possession of the
identity.

The honest boundary: DPoP does not fix return-URL
validation, and the empty-string prefix check is a bug
that needs its patch regardless. Nor does sender binding
help if the attacker can also steer the *initiation* —
here they cannot: the victim's browser or app starts and
authenticates the flow, so the initiator's key is the
victim's. The proof-key-hands test passes: the attacker
receives the identifier and nothing else.

## Notes / honesty checks

- Gating: SAML or OIDC authentication must be enabled, and
  the victim must complete the attacker-prepared flow (or,
  on Android, have a malicious app installed and complete
  an SSO login). Separate vault passwords or honored
  multifactor requirements can prevent completion for
  server-managed accounts. No identity-provider compromise
  is required.
- This is distinguished from the code-interception class
  the series filters (Umbraco #117553, XWiki
  CVE-2026-147535 and Turbo EA CVE-2026-68556 in this same
  window): those capture an authorization code, which
  PKCE protects. Psono leaks the login token identifier
  itself, redeemable as a bearer string — the token class.
- Psono's token is its own SSO session credential, not a
  third-party OAuth access token — the same
  session-credential boundary recorded for OpenAM #45049
  and Feathers #84. pydpop issues DPoP-bound OAuth tokens;
  it does not issue Psono sessions. The claim is about the
  control shape: bind redemption to the initiator's key.
- No new issue or report was filed against Psono for this
  piece: the CVEs are published. This analysis does not
  disturb anyone.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
