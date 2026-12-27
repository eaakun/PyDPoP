# Eighty-Three Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

Hex — the package manager for Elixir and Erlang — sent
the user's Hex.pm OAuth token to the API of any repository
the user had configured, if that repository had no API key
of its own. Configure a third-party repository, run a
normal command, and your Hex.pm login walks out the door
(CVE-2026-141265, HIGH 7.1, published 2026-12-07).

The bug is in `hex_core`, the library behind the `hex`
client and vendored into `rebar3` as `r3_hex_cli_auth`.
When an API request needs credentials,
`hex_cli_auth:with_api/3,4` resolves them in order: the
repository's own `api_key`, the parent repository's
`api_key`, then the stored global OAuth token from the
`get_oauth_tokens` callback. That last step never looks at
which repository the request is for. Repository requests
limit the global token to the `hexpm` repository and its
organizations; API requests do not. So for a repository
such as `custom` with `api_url` pointing at an
attacker-controlled server and no API key, the request
carries `authorization: Bearer <Hex.pm access token>` —
the user's Hex.pm login.

It gets worse in both directions. When the API answers 401
with `totp_required`, the client asks the user for their
two-factor code and sends it to the same API. The token is
refreshed with a request to the same API, which carries the
refresh token — without any answer from the API when the
stored access token is within five minutes of expiry, and
in later versions also on a 401 saying the token expired.
And `workload_identity_auth/2`, added in 0.20.0, does the
same with a CI job's OIDC token for the `hexpm` audience:
an API that answers `hexpm` receives a token Hex.pm accepts
for that job.

The operator of a repository API the user configured next
to Hex.pm — or anyone who controls that API — gets the
user's Hex.pm OAuth token, can obtain the two-factor code
and the refresh token, and can act as the user on Hex.pm,
including publishing packages. In CI the same flaw hands
over the job's Hex.pm Workload Identity token. The trigger
is ordinary use: `rebar3 pkgs <name>` calls `with_api/4`
once for every configured repository, and the `rebar3_hex`
tasks (`search`, `publish`, `owner`, `retire`, `user`) call
it with the selected repository's config. Users with only
Hex.pm and its organizations configured are not affected;
Hex itself sends every API request to a single API URL
under the `hexpm` repository name and is not affected.
Fixed in hex_core 0.22.0; rebar3 from 3.27.1 carries the
vulnerable vendored code.

Sources: NVD CVE-2026-141265
(https://nvd.nist.gov/vuln/detail/CVE-2026-141265); GitHub
Security Advisory GHSA-jpr7-62cv-j99c
(https://github.com/hexpm/hex_core/security/advisories/GHSA-jpr7-62cv-j99c);
ErlEF CNA record (https://cna.erlef.org/cves/CVE-2026-141265.html).

## Why it's DPoP-shaped

The misdelivery family, sixteenth outing — after Camel
#13, ORAS and axios #76, Kiali #71, and Superagent #72.
The shape is always the same: a client that attaches a
bearer token to a request whose destination the attacker
chooses. A sender-constrained token changes that deal: the
string is not sufficient without the holder's private key,
so a token captured by a hostile repository API fails
presentation on Hex.pm. The honest boundary, as ever: DPoP
does not fix the credential-resolution order. The fix is
what 0.22.0 does — stop sending the global token to
repositories that are not Hex.pm or its organizations, and
give every repository its own API key. What DPoP changes is
whether the misdelivered string is worth anything
afterwards.

What this one adds to the family is that the theft is
total, not partial. Earlier misdelivery entries mostly
leaked the access token alone, leaving the attacker to race
its expiry. Here the same flaw hands over the refresh token
too, and the two-factor code on demand — the complete
credential set, delivered by the victim's own tooling, to
an endpoint the victim configured themselves. And the CI
variant leaks a workload identity token, which is the
machine equivalent of the same mistake: a token minted for
the `hexpm` audience, presented to whoever claims to be
Hex.pm. The advisory's own workaround states the lesson in
one line: set an `api_key` for every repository that has
its own `api_url` — a credential should never travel
further than the service it was issued for.

The proof-key-hands test passes cleanly here: the attacker
receives the bearer string and nothing else. A DPoP-bound
Hex.pm token would arrive at the hostile API as a string
the attacker cannot present, because the proof key never
leaves the developer's machine or the CI runner. The
refresh token and the two-factor code are the honest
boundary's edge — DPoP binds the access token, not the
refresh flow — but the access token is the credential that
publishes packages, and it is the one the attacker can no
longer use.

## Notes / honesty checks

- Gating, stated plainly: the attack requires a user logged
  in to Hex.pm (or a CI job using Workload Identity) who
  makes an API request for a repository that is not
  `hexpm` or one of its organizations, has its own
  `api_url`, and has no `api_key`. Users with only Hex.pm
  configured are not affected. The exposure is exactly the
  users who added a third-party repository and trusted the
  client to keep their login where it belongs.
- DPoP does not fix the credential resolution, and Hex.pm
  does not issue DPoP-bound tokens today — the angle is the
  token class, not a claim about Hex.pm's roadmap. The fix
  is hex_core 0.22.0, or per-repository API keys as the
  workaround. The DPoP angle is the second line of
  defence: had the Hex.pm token been sender-bound, the
  misdelivered string would have been unredeemable without
  the holder's proof key.
- The Hex.pm token is a genuine OAuth access token — the
  user's login to the package registry — so this entry
  needs no session-credential caveat. What it does need is
  the scope caveat: the token grants what Hex.pm grants,
  which includes publishing packages as the user. That is
  the blast radius, and it is why a package registry's
  login token is worth stealing.
- Hex is an Erlang/Elixir project, not a Python one, and
  this is analysis, not a pitch: pydpop is a Python
  library and has no role in fixing hex_core. Upgrading to
  0.22.0 is the fix. What carries over is the control
  shape — a token bound to its holder's key survives the
  client that hands it to a stranger — and that is the only
  claim this piece makes about DPoP.
- No new issue or report was filed against hex_core for
  this piece: the advisory and the CVE are published, and
  the fix is shipped. This analysis does not disturb anyone.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
