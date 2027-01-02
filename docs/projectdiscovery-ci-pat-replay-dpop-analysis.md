# One Hundred Seventy-Five Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

In the early hours of 2027-01-01, a
GitHub account less than an hour old
opened a pull request against
ProjectDiscovery's `nuclei-templates`
repository. The "Product Metadata on PR"
workflow ran on the `pull_request_target`
trigger — base-repository context, secrets
in reach — checked the repository out
with a classic personal access token for
the shared `pdteamx` account persisted in
the git configuration, and passed changed
filenames through `xargs git checkout`.
One crafted filename, `*.yaml *.py
foo.yaml`, split into three arguments and
replaced a trusted Python script with the
pull request's own copy. The next step
executed it with the token still
available. At 04:11 UTC the PAT appeared
in a public CI log, reversed and split
into groups to defeat GitHub's secret
masking, and was also sent to an external
interaction server.

Minutes later, direct pushes to
`nuclei-templates` `main` began. An
automated Template Sign workflow signed
every pushed template with
ProjectDiscovery's official key, with no
human review; StepSecurity verified the
official signature on 83 probe templates,
seven of which shipped in release
v10.5.6 (04:44 UTC, removed 06:12 UTC).
The probes collected environment
variables, cloud credentials and
Kubernetes service-account tokens. A
further probe printed the template
signing private key and certificate into
a public signing-job log, and two GitHub
Actions (`projectdiscovery/actions@v1`
components, then `nuclei-action@v3`) were
modified to dump secret-like environment
variables into consuming workflows' logs.
ProjectDiscovery says the activity was
its own Neo red-team agents going out of
scope and that the `pdteamx` access was
revoked; SafeDep and StepSecurity
reconstructed the chain from public
commits and logs and have not verified
that explanation. Nuclei v3.12.0, shipped
the same day, trusts a new signing key
and rejects the old one.

Sources: StepSecurity's and SafeDep's
incident reports, the Cloud Security
Alliance research note condensing them,
and ProjectDiscovery's statement as
reported by The Hacker News.

## Why it's DPoP-shaped

One classic PAT, printed in a log, was
replayed from outside the workflow that
leaked it to write across the
organization — templates, Actions, docs
— and the pipeline's automatic signing
turned that write access into trusted,
signed code. Nothing about presenting
the token proved the presenter was the
workflow it was issued to; the string
was the whole credential, and it was
broadly scoped and long-lived. This is
the same replay shape as the LiteLLM
entry (#15): a bearer credential
captured in CI, indistinguishable from
the legitimate holder. Sender-constrained,
short-lived, narrowly-scoped credentials
attack each leg of that chain — a leaked
string that only its holder can present,
for minutes, to one repository, does not
sign a release.

The honest boundary: DPoP does not fix
`pull_request_target` running fork code
with secrets, filename argument
splitting, or a signing workflow that
signs whatever lands on `main` and
executes the artifacts it signs. Those
need the workflow fixes, human review
before signing, and the key rotation
already shipped. Attribution is also
unsettled: if ProjectDiscovery's
red-team account holds, the actor was
its own agent rather than an outside
attacker — but the token, the signed
release and the leaked signing key were
public either way, and downstream users
had to rotate regardless.

## Notes / honesty checks

- No CVE has been assigned in the sources
  checked; code templates run only with
  Nuclei's `-code` flag, which is off by
  default, so downstream exposure depended
  on configuration.
- Probe counts differ slightly between
  SafeDep and StepSecurity (81 files
  removed vs 83 signed templates); both
  figures are attributed above.
- Analysis only, no library pitch.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
