# One Hundred Sixty-Five Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

CVE-2026-161494, published 2026-12-29, HIGH 7.7:
the XWiki OpenID Connect extension did not
properly bind an access token to the user it was
created for. A user with an account who could
create a token could use this to be authenticated
as superadmin, and then execute arbitrary code on
the server. The extension is not bundled with
XWiki Standard by default and must be installed
manually; only instances where token
authentication is enabled are affected. Patched
in OpenID Connect 2.26.0, with no known
workaround other than upgrading.

This is a second, distinct failure in the same
extension and the same fixed release as entry
#161 (CVE-2026-160938, an ID token accepted
without signature verification). Yesterday the
identity was whatever the string said; today the
string was genuine, but it was not tied to its
owner.

Sources: NVD record for CVE-2026-161494; XWiki
advisory GHSA-r3gg-3vvw-2q76; fix commit
bb28dd88; XWiki issue OIDC-310.

## Why it's DPoP-shaped

A token that is not bound to the user it was
created for is a bearer string in the purest
sense: possession is identity, and the identity
it confers is not even the presenter's. The
attacker needed no stolen credential — their own
legitimately created token, presented in the
right way, authenticated as superadmin. Every
binding that should have been checked at
presentation time — this token, this subject,
this holder — collapsed into "a valid token
exists".

The honest boundary: sender-constraining alone
does not repair a subject-binding bug. If the
verifier maps a correctly presented, holder-bound
token to the wrong principal, DPoP faithfully
proves the wrong person holds the key. The fix
is the one in 2.26.0: bind the token to its
subject and check that binding on every use.
What holder binding adds is the second,
independent check — the token must be presented
by the key it was issued to, for the subject it
was issued to — so that a single omitted
comparison no longer silently promotes any
account to superadmin. Defence in depth is not a
slogan here; it is the difference between one
missing check and two. No exploitation is
reported in the sources checked.

## Notes / honesty checks

- Gating: manual-install extension, token
  authentication must be enabled, attacker needs
  an account that can create a token.
- Distinct from #161: genuine token, wrong
  principal — not a forged assertion.
- Analysis only, no library pitch.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
