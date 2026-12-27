# Ninety-Eight Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

Bruno — the open-source API client — attached the user's
GitHub token to the clone URL of any Git repository,
without checking which host the URL pointed to.
CVE-2026-150266 (HIGH 8.6, NVD published 2026-12-11,
GHSA-rgp4-7xcc-wmvq, fixed in v4.4.0): a
`bruno://app/collection/import/git?url=<url>` deep link
opens the clone dialog for an attacker's server, and
when the user clicks Clone, Bruno sends the GitHub token
to that server as HTTP Basic credentials. The token can
come from Bruno's GitHub settings, a `GITHUB_TOKEN`
environment variable, or a logged-in GitHub CLI. Affects
Bruno v3.3.0 through v4.3.0; the token-injecting GitHub
integration arrived in v3.3.0.

The dialog asks about cloning a repository. It does not
ask whether the user's GitHub credential should be mailed
to whoever owns the host in the link — Bruno had already
decided that, for every host.

Sources: NVD CVE-2026-150266
(https://nvd.nist.gov/vuln/detail/CVE-2026-150266);
GitHub advisory GHSA-rgp4-7xcc-wmvq
(https://github.com/usebruno/bruno/security/advisories/GHSA-rgp4-7xcc-wmvq).

## Why it's DPoP-shaped

The token-misdelivery family — Camel's redirect
re-attachment (#13), a2a-java's cross-origin Authorization
forwarding, axios's subdomain forwarding: a client hands
a bearer credential to a destination that was never
checked against the credential's intended audience. A
sender-bound token captured this way is inert at the
attacker's server and everywhere else: presenting it
requires the holder's proof key, which never rode in the
clone URL. The capture still happens; the private-repo
access does not.

The honest boundary: GitHub personal access tokens are
not RFC 9449 DPoP tokens, and GitHub does not accept
proof-of-possession presentation for them — the angle is
the sender-constraint pattern, not a drop-in fix. The fix
is the one v4.4.0 ships: only attach the token when the
clone host is the host the token belongs to. Anyone who
cloned from an untrusted deep link on an affected version
should rotate the token.

## Notes / honesty checks

- Gating: the victim must open a `bruno://` clone link
  and click Clone, and a GitHub token must be reachable
  from settings, environment, or `gh`. Default
  configuration otherwise; no GitHub integration setup
  in Bruno is required.
- Fresh disclosure: advisory and CVE both published
  2026-12-11, fix already shipped in v4.4.0.
- Bruno is a TypeScript/Electron project; pydpop is a
  Python library with no role in fixing it. Upgrading to
  v4.4.0 is the fix.
- No new issue or report was filed against Bruno for
  this piece: the advisory is published and the patch
  is shipped.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
