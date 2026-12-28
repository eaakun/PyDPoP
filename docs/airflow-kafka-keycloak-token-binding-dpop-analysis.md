# One Hundred Fifty-Nine Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incidents

Two Apache Airflow provider advisories, both
published 2026-12-27, both rated moderate by
Apache (no CVSS score in the NVD records yet),
failing in opposite directions.

CVE-2026-146890 (CWE-522): the Apache Kafka
provider, 1.8.0 before 3.2.0, decided a broker was
Google Managed Kafka whenever the
`bootstrap.servers` setting merely contained the
strings `managedkafka` and `cloud.goog`, without
checking that the host belongs to Google. A user
allowed to edit a Kafka connection — but not to
read the `google_cloud_default` connection — could
point the broker at a host they own whose name
contains those strings, and with SASL_SSL and
OAUTHBEARER the hook then sent the current Google
OAuth access token from `google_cloud_default` to
that broker. The token could be used against
Google Cloud APIs with the service account's
permissions until it expired. Fixed in
apache-airflow-providers-apache-kafka 3.2.0; the
fix matches every bootstrap server against the
`<...>.managedkafka.<project>.cloud.goog` host
form instead of a substring.

CVE-2026-137658 (CWE-565): in the Keycloak auth
manager, 0.10.0 before 0.14.0, the fix for
CVE-2026-76186 did not cover the refresh-token
cookie. The access-token cookie was checked
against the signed Airflow session identity; the
refresh-token cookie was attached without that
check. When the access token expired, the session
was refreshed with whatever refresh token the
cookie held, so an authenticated Airflow user
holding another user's Keycloak refresh token
could take over that user's session. Fixed in
apache-airflow-providers-keycloak 0.14.0; the fix
rejects a refresh-token cookie whose `sub` is not
the session user, as was already done for the
access token.

Sources: NVD records for CVE-2026-146890 and
CVE-2026-137658; Apache advisories
(https://lists.apache.org/thread/woy68wcrr464k369jpv8byy2to4z37br
and
https://lists.apache.org/thread/61c4t5zxsxst407sn1288ophdfgjpd0o);
fix PRs apache/airflow#78222 and
apache/airflow#78140.

## Why it's DPoP-shaped

One token was sent to a recipient nobody verified;
the other was accepted from a presenter nobody
bound. The Kafka flaw is token misdelivery by
substring: the custodian handed a live Google
access token to any host whose name *contained*
the right words, and because the token is a bearer
token, the receiving host needed nothing else to
spend it against Google Cloud. The Keycloak flaw
is the mirror image: a refresh token was honoured
without checking it belonged to the session
presenting it, so possession alone — of someone
else's token — was enough to become them. Recipient
binding missing on the way out, presenter binding
missing on the way in; the same control, absent in
both directions, in one disclosure batch.

The honest boundary: sender-constraining the
Google access token would have changed the first
flaw's outcome — a token mailed to the wrong broker
that only its holder's key can present is a dead
string in the attacker's log — but it would not
have stopped the sending; exact recipient
verification is the primary control, and the patch
is that control. For the second flaw the boundary
is tighter: a refresh token is not a DPoP access
token, and DPoP-bound access tokens alone would not
fix a refresh path that mints new ones for whoever
presents the cookie. What fixes it is the same
principle applied to the refresh grant — bind the
token to its presenter or session and check that
binding on every use, which is exactly what the
patch now does with `sub`. No exploitation is
reported in the sources checked.

## Notes / honesty checks

- Gating: the Kafka flaw needs permission to edit
  a Kafka connection (not to read
  `google_cloud_default` — that separation is what
  the flaw defeats); the Keycloak flaw needs an
  authenticated session plus another user's refresh
  token already in hand. Neither is unauthenticated.
- Severity is Apache's "moderate" for both; NVD
  had published no CVSS score at check time
  (2026-12-28). Do not read a number into either.
- Analysis only, no library pitch.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
