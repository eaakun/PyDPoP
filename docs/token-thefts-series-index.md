# One Hundred Seventy-Eight Token Thefts, One Missing Control — series index

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

Bearer tokens are strings; strings can be copied. This running series documents real,
independently-verified token-theft and token-forgery incidents in the OAuth / MCP /
AI-tooling ecosystem — each checked against primary sources (NVD, vendor advisories) —
and shows, for each one, exactly where sender-constrained tokens (RFC 9449 DPoP) would
and would not have changed the outcome.

The honest boundary, stated once: **DPoP does not fix the underlying bug** — a missing
origin check, a cleartext device-code flow, or a hardcoded signing key still needs its
patch. What DPoP changes is the *economics of the stolen token*: a token that only its
holder can present turns every "the string is the identity" failure into one that
requires stealing an actual private key. The patch closes this door; DPoP makes the
next theft a non-event.

1. [The MCP OAuth Credential Theft, and the DPoP Backstop Nobody Mentions](mcp-oauth-theft-dpop-analysis.md)
   — CVE-2026-104850: a malicious MCP server could steal a client's OAuth credentials
   (client secret, auth code, PKCE verifier) through unvalidated issuer discovery.
2. [Two Token Thefts in One Week, One Missing Control](two-token-thefts-one-missing-control.md)
   — the MCP SDK flaw (CVE-2026-104850, HIGH 7.5), plus CVE-2026-76286: Splunk MCP
   Server <1.2.1 sent the platform auth token to an attacker-configured URL.
3. [Three Token Thefts, One Missing Control](ditto-oauth-theft-dpop-analysis.md)
   — CVE-2026-107503: Ditto Explorer OAuth token theft (HIGH).
4. [Four Token Thefts, One Missing Control](wpo365-oauth-theft-dpop-analysis.md)
   — CVE-2026-104759: WPO365 OIDC nonce replay → `id_token` replay (HIGH 8.1) — the
   biggest blast radius of the series.
5. [Five Token Thefts, One Missing Control](openwebui-session-token-theft-dpop-analysis.md)
   — GHSA-vpq8-f445-hcq7: Open WebUI's message listener never checked `event.origin`,
   so any website the victim visited could harvest their session token (HIGH 8.1).
6. [Six Token Thefts, One Missing Control](mcp-remote-oauth-theft-dpop-analysis.md)
   — CVE-2026-108716: mcp-remote 0.8.0–0.14.3 transmitted device-code OAuth tokens in
   cleartext (MEDIUM 5.3).
7. [Seven Token Thefts, One Missing Control](openwebui-cookie-jar-disclosure-dpop-analysis.md)
   — CVE-2026-109292: Open WebUI OAuth-mode connections forwarded the full browser
   cookie jar to destination servers (MEDIUM).
8. [Eight Token Thefts, One Missing Control](hitachi-remotops-jwt-forgery-dpop-analysis.md)
   — CVE-2026-108336: Hitachi RemotOps Agent hardcoded JWT key (CWE-321, CRITICAL 9.1)
   — admin tokens mintable from the public repository.
9. [Nine Token Thefts, One Missing Control](mcp-context-forge-forged-admin-token-dpop-analysis.md)
   — CVE-2026-53709: IBM mcp-context-forge hardcoded `JWT_SECRET_KEY` plus a
   platform-admin bootstrap (CRITICAL), and CVE-2026-110612: vlife's hardcoded HS256
   key signing `superUser=true` tokens — three minted-admin CVEs in two days.
10. [Ten Token Thefts, One Missing Control](mattermost-oauth-session-switch-dpop-analysis.md)
    — CVE-2026-19076: Mattermost's `POST /api/v4/users/login/switch` never rejected
    OAuth app sessions, so a stolen OAuth bearer token meant permanent SSO account
    takeover (MEDIUM 4.4, CWE-863); the sibling CVE-2026-19600 (authentication tokens
    written into server logs) was the ready-made theft channel — the purest
    stolen-bearer-replay shape of the series.
11. [Vikunja's WebSocket Revocation Bypass](vikunja-websocket-revocation-bypass-dpop-analysis.md)
    — CVE-2026-111917: Vikunja's WebSocket `handleAuth` never checks the JWT `sid`
    against the sessions table, so a stolen access token keeps the victim's
    `notification.created` pushes flowing in real time after session deletion or
    TOTP enrollment — revocation simply never reaches the endpoint (MEDIUM 6.5,
    CWE-613, fixed in 2.7.0).


12. [Twelve Token Thefts, One Missing Control](vanus-default-admin-token-dpop-analysis.md)
    — CVE-2026-111998: Vanus 0.8.0–0.9.0 ships a hardcoded default admin Bearer token;
    unauthenticated remote attackers replay the public string to the gateway gRPC
    proxy port for cluster-admin (CRITICAL 9.3/9.8, CWE-1392). The purest specimen
    of the series thesis — no theft needed, the token is public source; DPoP-bound
    issuance neutralizes the entire replay class.

13. [Thirteen Token Thefts, One Missing Control](camel-http-redirect-credential-disclosure-dpop-analysis.md)
    — CVE-2026-85251: Apache Camel `camel-http` re-attached `Authorization: Bearer`
    to every redirect target and registered basic/digest credentials against an
    any-host `AuthScope` (HIGH 7.5, `followRedirects=true`, fixed in 4.18.5 / 4.22.1 /
    4.23.0) — one `Location:` header is all a remote endpoint needs to harvest
    your tokens.

14. [Fourteen Token Thefts, One Missing Control](cloud-shell-cswh-oauth-exfiltration-dpop-analysis.md)
    — CVE-2026-85267: Google Cloud Shell Cross-Site WebSocket Hijacking — an
    unauthenticated attacker could hijack an active session and exfiltrate the
    user’s OAuth access token from a cross-origin WebSocket (no CVSS; patched
    2026-07-22, NVD-published 2026-10-20). Retrospective write-up, not a live
    fire — but the highest-profile bearer-string casualty so far: exfiltrating
    the string would no longer exfiltrate access under DPoP.

15. [Fifteen Token Thefts, One Missing Control](litellm-supply-chain-stolen-github-tokens-dpop-analysis.md)
    — 2026-10-21: attackers published a malicious `litellm==1.107.0` (PyPI +
    Docker, ~23M weekly downloads) using stolen GitHub CLI OAuth tokens from
    three engineers' accounts; a credential stealer ("privcollect") plus a
    backdoor rode the poisoned `latest` tag for ~2 hours. The string was the
    identity: bearer-token replay turned stolen CLI tokens into
    release-pipeline authority — DPoP-bound tokens would have been inert in
    the attacker's hands.

16. [Sixteen Token Thefts, One Missing Control](better-auth-magiclink-state-confusion-dpop-analysis.md)
    — CVE-2026-114607: better-auth OAuth sign-in `state` redeemable as a Magic
    Link token (cross-protocol state confusion, unauthenticated session takeover,
    CRITICAL 9.1, fixed in 1.7.7) — a session issued to the wrong holder is only
    useful if it can be replayed.

17. [Seventeen Token Thefts, One Missing Control](authlib-octkey-token-forgery-batch-dpop-analysis.md)
    — the library that inspired pydpop had a token-forgery week: Authlib 1.9.0/1.9.1
    batch, OctKey key-validation bypasses forging arbitrary claims (HIGH 7.4 ×2)
    plus captured-token replay shapes (MEDIUM ×2) — DPoP is the last line of
    "a forged token still needs a real key".

18. [Eighteen Token Thefts, One Missing Control](reqllm-websocket-bearer-theft-dpop-analysis.md)
    — CVE-2026-107685: agentjido req_llm ≥1.9.0 <1.29.0 started WebSockex
    with `verify: :verify_none` (and dropped callers' `cacerts`/`ssl_options`),
    so an on-path attacker read the `authorization` bearer header of every
    OpenAI Responses/Realtime/Codex WebSocket session — the captured OAuth
    access token is replayable from anywhere unless it is sender-bound.

19. [Nineteen Token Thefts, One Missing Control](kruize-autotune-credential-disclosure-dpop-analysis.md)
    — CVE-2026-110975: Kruize Autotune's unauthenticated REST API serialized
    datasource configs with default Gson — basic-auth passwords, bearer tokens,
    API keys, and OAuth2 client secrets returned in cleartext to any network
    client (HIGH 7.4). The bearer-token portion dies on contact with DPoP;
    static secrets need their own fix.

20. [Twenty Token Thefts, One Missing Control](kener-dummy-secret-session-forgery-dpop-analysis.md)
    — CVE-2026-116747: Kener 3.0.0 through before 4.1.10 falls back to a
    hardcoded `DUMMY_SECRET` when `KENER_SECRET_KEY` is unset (HIGH 8.1,
    CWE-321) — an unauthenticated attacker knowing one admin email forges a
    `kener-user` cookie straight into `/manage/api`. The forgery family, at
    its purest: nothing is stolen, the token is minted on demand — and a
    sender-constrained token is exactly what a minted string cannot redeem.

21. [Twenty-One Token Thefts, One Missing Control](nest-admin-hardcoded-jwt-secret-dpop-analysis.md)
    — CVE-2026-117564: nest-admin before 1.0.1 committed a hardcoded
    `JWT_SECRET` in `.env.production` (CRITICAL 9.8, CWE-321) — an
    unauthenticated attacker self-signs a JWT that `JwtStrategy` and
    `RbacGuard` accept for any user ID or the admin role. The forgery
    family, fourth occurrence — and this time the forged object is a
    standard JWT access token itself, squarely on DPoP's home ground.
    Upgrade to 1.0.1 is not enough alone: deployed instances must also
    rotate the key.

22. [Twenty-Two Token Thefts, One Missing Control](redaxo-predictable-secret-login-forgery-dpop-analysis.md)
    — CVE-2026-117532: REDAXO core 5.3.0 through 5.21.3 (patched in
    5.21.4) — the `structure/history` plugin's session-tied secret could
    be pushed into a predictable state unauthenticated, letting an
    attacker forge a temporary login token for any account including
    admin (CRITICAL 9.8); outside live mode the admin session escalates
    to code execution. The twist the series had not seen: the key was
    never leaked, only made guessable. Retrospective disclosure — the
    patch shipped 2026-08-03, the CVE published 2026-10-27.

23. [Twenty-Three Token Thefts, One Missing Control](triggerdev-cli-auth-code-pat-takeover-dpop-analysis.md)
    — CVE-2026-114089: Trigger.dev before 4.5.2 minted a Personal Access
    Token with no consent step when a logged-in victim was lured to
    `/account/authorization-code/<code>`, and the victim's PAT could
    then be collected from the unauthenticated `/api/v1/token`
    endpoint (HIGH 8.8, CWE-352, fixed in 4.5.2) — full account
    takeover from one lured click, and the closest sibling of #16's
    cross-protocol state confusion: a token in the wrong hands through
    a flow confusion, not a break-in.

24. [Twenty-Four Token Thefts, One Missing Control](kafka-oauthbearer-jwks-fallback-dpop-analysis.md)
    — CVE-2026-110985: Kafka brokers on SASL/OAUTHBEARER with the
    default validator and no JWKS endpoint URL silently fell back to a
    non-verifying validator, accepting any structurally valid JWT —
    including `alg:none` — and letting an unauthenticated remote
    attacker forge any principal, superusers included (fixed 4.2.2,
    4.3.1, 4.4.0, fail-closed) — the series' purest "the verifier does
    not verify" specimen, and its thinnest DPoP angle yet: a verifier
    that verifies nothing cannot be fixed by sender-constrained tokens.

25. [Twenty-Five Token Thefts, One Missing Control](openam-cdsso-session-token-exposure-dpop-analysis.md)
    — CVE-2026-45049: OpenAM's CDSSO servlet let a logged-in user's raw
    session token be POSTed to an attacker-controlled URL when the
    victim visited a crafted link (HIGH 8.3, through 16.0.6, patched
    16.1.1) — a bearer credential replayable across every domain the
    session logged into, gated on CDSSO being enabled, user
    interaction, and an absent non-default configuration; the
    vendor's own restricted-token binding is the same idea DPoP
    applies to OAuth access tokens.

26. [Twenty-Six Token Thefts, One Missing Control](hardcoded-jwt-secrets-opendeepwiki-ngantdadmin-dpop-analysis.md)
    — Two hardcoded-JWT-secret forgeries published the same day:
    CVE-2026-119597 (OpenDeepWiki through 2.0.6, CRITICAL 9.3 — the
    fix commit is on main but no release carries it) and
    CVE-2026-61737 (ng-antd-admin before 22.0, CRITICAL 9.8 — the fix
    shipped in v22.0 but old deployments never upgraded) — one
    lesson in both directions: "patched" and "protected" are
    different states, and the gap between them is where forged
    tokens keep working.

27. [Twenty-Seven Token Thefts, One Missing Control](aj-report-hardcoded-jwt-share-token-dpop-analysis.md)
    — CVE-2026-120209: AJ-Report through 1.7.1 signs Share-Tokens with a
    hardcoded JWT secret (CWE-321, CRITICAL 9.8) — an unauthenticated
    attacker forges a Share-Token with reportCode 'dataSet' and reaches
    the testTransform endpoint, which hands scripts to GroovyClassLoader
    for unauthenticated RCE. No fixed version is marked in the CVE
    record as of publication.
28. [Twenty-Eight Token Thefts, One Missing Control](kaniko-azure-token-misdelivery-dpop-analysis.md)
    — CVE-2026-105769: kaniko before 1.25.20 (CRITICAL 9.3) — the ACR
    credential helper's unanchored regex treats any hostname containing
    .azurecr.io as an ACR registry, so a Dockerfile FROM
    x.azurecr.io.attacker.com/img sends the build's Azure AD ARM access
    token to the attacker's /oauth2/exchange — the token is replayable
    against ARM and exchangeable for ACR credentials (fixed in 1.25.20).
29. [Twenty-Nine Token Thefts, One Missing Control](mcp-client-resource-confusion-dpop-analysis.md)
    — Two MCP clients, one missing check, published the same day:
    CVE-2026-123272 (mcp-go < 1.2.1) and CVE-2026-123271 (ChatCLI <
    v1.215.2), both HIGH 8.0 — each took the resource indicator straight
    from the server's Protected Resource Metadata, letting a malicious
    MCP server claim another resource and walk away with the user's
    bearer token (fixed in 1.2.1 / v1.215.2).
30. [Thirty Token Thefts, One Missing Control](ofbiz-hardcoded-jwt-forgery-dpop-analysis.md)
    — CVE-2026-105330: Apache OFBiz 24.09.06/07 (CWE-321, no CVSS yet)
    — the factory-default security.token.key signs JWT SSO tokens, and
    deployments upgraded from pre-CVE-2026-31986 versions with old
    security.properties and internal SSO enabled let an unauthenticated
    remote attacker forge any JWT for full admin access. Upgrading to
    24.09.08 is not enough alone: the key must also be rotated
    (./gradlew rotateSecretKeys).
31. [Thirty-One Token Thefts, One Missing Control](vikunja-token-misdelivery-dpop-analysis.md)
    — Two Vikunja token-misdelivery CVEs published the same day, both fixed
    in 2.7.1: CVE-2026-123513 (MEDIUM 6.8) — the frontend sends the stored
    bearer token and desktop OAuth refresh token to an attacker-chosen API
    URL; and CVE-2026-123499 (MEDIUM 5.9) — veans sends VEANS_TOKEN as a
    Bearer header to a server named in a repo-controlled .veans.yml. The
    project's second appearance in the series (#11 was the WebSocket
    revocation bypass) — the token string keeps being treated as the
    identity, one endpoint at a time.
32. [Thirty-Two Token Thefts, One Missing Control](mittwald-mcp-session-token-theft-dpop-analysis.md)
    — Mittwald's MCP server flaw (exploited 2026-10-27, disclosed
    2026-11-07, no CVE yet): the attacker read the session tokens of
    customers who used the server, and each token opened mStudio with
    the customer's rights — 56 customer projects compromised, eight
    days undetected. The series' first real-world MCP-server token
    theft with customer impact; the proof-key-hands test passes (the
    tokens were stolen from the holder's store, not minted to the
    attacker), with the honest boundary that these are session tokens,
    not RFC 9449 OAuth access tokens, and the flaw itself is still
    undisclosed.
33. [Thirty-Three Token Thefts, One Missing Control](thunderbird-oauth-token-cleartext-dpop-analysis.md)
    — CVE-2026-126136: Thunderbird sent the user's OAuth2 access token
    over unencrypted HTTP for Exchange accounts (EWS / Microsoft
    Graph) — a network observer could take the token and walk into
    the mailbox until it expired (Mozilla impact moderate, fixed in
    160 / 153.7). The cleartext-theft shape, met for the first time
    in a mainstream end-user client rather than a library or server.
34. [Thirty-Four Token Thefts, One Missing Control](hardcoded-secrets-whms-versa-forgery-dpop-analysis.md)
    — Two hardcoded-secret forgeries published within an hour of each
    other: CVE-2026-125383 (INDOTALENT WHMS, CRITICAL 9.3 — a
    hard-coded JWT signing key, issuer, and audience in
    appsettings.json lets an unauthenticated remote attacker forge
    tokens for any user ID or role) and CVE-2026-107244 (Versa VOS,
    HIGH 7.6 — a hardcoded key and IV let an unauthenticated
    attacker compute a valid token for the ZTP service's /decryptTest
    endpoint and obtain a fully authenticated session; gated on the
    service being left enabled after provisioning). The forgery
    family, eighth occurrence — rotate the secret first, then make
    the token worthless without its key.
35. [Thirty-Five Token Thefts, One Missing Control](nextscan-woocommerce-token-forgery-dpop-analysis.md)
    — Two CRITICAL 9.8s published the same day, one forging and one
    asking: CVE-2026-126797 (NextScan ns-admin 1.1.0–1.2.0, CWE-321
    — a hardcoded JWT signing key lets an unauthenticated attacker
    sign HS256 X-Access-Tokens with the public super administrator
    role ID; no fixed version named yet) and CVE-2026-123695
    (Security For WooCommerce through 1.0.16, CWE-269 — unrestricted
    REST API routes let an unauthenticated user generate and retrieve
    login tokens for any user, including administrators; no known
    fix, PoC due 2026-12-09). The forgery family's ninth occurrence,
    and its mirror image — with the binding caveat that a
    token-generation endpoint must bind to the account owner's key,
    not the caller's.
36. [Thirty-Six Token Thefts, One Missing Control](mongodb-node-driver-oidc-token-disclosure-dpop-analysis.md)
    — CVE-2026-126835: the MongoDB Node.js driver 6.7.0–7.8.x did
    not consistently enforce its permitted-host restriction during
    OIDC authentication, so a bearer token from the embedding
    application's own login callback could be sent to a host
    outside the allowlisted set (MEDIUM 6.5, CWE-923, fixed in
    7.9.0). The misdelivery family's fifth outing — the connection
    string is becoming the new redirect URI.
37. [Thirty-Seven Token Thefts, One Missing Control](nodepress-tensei-hardcoded-jwt-forgery-dpop-analysis.md)
    — Two CRITICAL 9.8 hardcoded-JWT-secret forgeries published the
    same day: CVE-2026-129952 (NodePress through 8.5.1 — the
    `'nodepress-secret'` fallback key lets an unauthenticated
    attacker sign HS256 admin bearer tokens) and CVE-2026-129552
    (Tensei through 0.11.5 — `@tensei/auth` falls back to
    `'auth-secret-key'` when `JWT_SECRET` is unset, so tokens with
    arbitrary user IDs are signable; no fixed version named for
    either). The forgery family's tenth occurrence.
38. [Thirty-Eight Token Thefts, One Missing Control](deepaudit-aws-mcp-token-exfiltration-dpop-analysis.md)
    — Three tokens that walked out the door, published the same
    day: CVE-2026-129877 (DeepAudit 2.0.0-beta.1–3.8.0, HIGH 7.5 —
    an unauthenticated `GET /api/v1/config/defaults` returns the
    operator's LLM keys and GitHub/GitLab tokens) and
    CVE-2026-129880 (DeepAudit 2.0.0-beta.5–3.8.0, HIGH 7.7 — SSRF
    via `repository_url` delivers the server-wide GitLab/Gitea
    token to an attacker host), plus CVE-2026-126681 (AWS Labs
    Timestream for InfluxDB MCP Server before 0.0.19, MEDIUM 5.5 —
    prompt injection sends the configured InfluxDB API token to a
    crafted endpoint; fixed in 0.0.19, rotate tokens). The
    misdelivery family's sixth and seventh outings — and the first
    to arrive through a prompt.
39. [Thirty-Nine Token Thefts, One Missing Control](shiro-session-fixation-dpop-analysis.md)
    — CVE-2026-74762: Apache Shiro through 3.0.0 never rotates the
    session when a subject is restored from a "Remember me" cookie,
    and accepts session IDs from the request URL even with URL
    rewriting disabled (MEDIUM 5.9, CWE-384, fixed in 3.0.1) — the
    oldest trick in the series' book, in the framework that guards
    half of Java. One of seventeen Apache flaws published
    2026-11-13/14; the 9.1 LDAP headliner stays out as issuance-class.
40. [Forty Token Thefts, One Missing Control](bisheng-greaterwms-hardcoded-jwt-forgery-dpop-analysis.md)
    — Two forgeries published within minutes of each other:
    CVE-2026-130840 (BISHENG before 3.0.0, CRITICAL 9.8 — a
    hard-coded default `jwt_secret` lets an unauthenticated attacker
    forge HS256 admin tokens; fixed in 3.0.0) and CVE-2026-130868
    (GreaterWMS through 2.1.54, HIGH 7.4 — the `openid` token is an
    unsalted MD5 of username and registration timestamp,
    brute-forceable offline; no fixed version named). The forgery
    family's eleventh occurrence — and the second time the secret
    was never leaked at all, only never secret.
41. [Forty-One Token Thefts, One Missing Control](flowise-mcp-server-token-disclosure-dpop-analysis.md)
    — CVE-2026-130796: Flowise 3.1.3–3.1.4 returns the MCP server
    bearer token in the unauthenticated public-chatflow response
    (HIGH 8.2), and the leaked token invokes chatflows past the
    API-key check, consuming the owner's model quota — the
    disclosure family's MCP-native outing; no fixed version named
    yet.
42. [Forty-Two Token Thefts, One Missing Control](rucio-ssh-challenge-token-confusion-dpop-analysis.md)
    — CVE-2026-100397: Rucio's token validator could not tell an
    SSH challenge nonce from an auth token (CRITICAL 10.0), so an
    unauthenticated attacker requested a challenge token for any
    account and presented it as the auth token — admin included
    (fixed in 35.9.1 / 38.6.1 / 40.4.2 / 41.1.1). The first
    type-confusion case in the series: the string was never issued
    as an auth token at all.
43. [Forty-Three Token Thefts, One Missing Control](obot-resource-confusion-token-theft-dpop-analysis.md)
    — CVE-2026-130766: Obot 0.26.0–before 0.27.0 took the resource
    identifier straight from a remote MCP server's Protected
    Resource Metadata, letting a malicious server claim another
    service and walk away with the victim's access token (HIGH
    8.0, fixed in 0.27.0) — the resource-confusion shape's third
    outing, the misdelivery family's eighth. The same-release
    sibling CVE-2026-130764 (SSRF token-endpoint hijack) is
    recorded in the piece as endpoint-hijack class, not
    DPoP-shaped.
44. [Forty-Four Token Thefts, One Missing Control](ansibleforms-openondemand-hardcoded-secret-forgery-dpop-analysis.md)
    — Two CRITICAL forgeries published one minute apart:
    CVE-2026-73969 (AnsibleForms before 6.2.1, 9.8 — a public
    hard-coded fallback JWT secret mints admin tokens when
    ACCESS_TOKEN_SECRET is unset; fixed in 6.2.1) and
    CVE-2026-55171 (Open OnDemand before 4.1.6 / 4.2.3, 9.1 —
    OIDCCryptoPassphrase defaults to SHA1(servername), so an
    unauthenticated attacker derives the key and forges another
    user's session cookie; fixed in 4.1.6 / 4.2.3 and
    ood-ansible 4.2.1). The forgery family's twelfth
    occurrence — and the second time the secret was never
    leaked at all, only never secret.
45. [Forty-Five Token Thefts, One Missing Control](flowintel-predictable-session-id-dpop-analysis.md)
    — CVE-2026-133652: FlowIntel before 4.1.0 used a bare
    numeric user ID as the browser session identifier, so
    an unauthenticated attacker presents any user's number
    — `1` is the administrator — and is logged in as them
    (HIGH 7.2, fixed in 4.1.0). The forgery family's
    thirteenth occurrence, and its purest specimen: no
    secret was leaked, derived, or guessed, because there
    was no secret at all. The bundled lifecycle failures
    (remember-me surviving password change, no rotation,
    no current-password check) are recorded in the piece
    as revocation semantics DPoP does not fix.

46. [Forty-Six Token Thefts, One Missing Control](xo-token-confusion-login-token-theft-dpop-analysis.md)
    — CVE-2026-133469: Xen Orchestra before 6.9.2 / 6.10.1
    turned `authenticationToken=j:{}` into an empty object,
    and the token collection treated it as an unfiltered
    lookup — returning its first token and authenticating
    as that token's owner, then handing out reusable login
    token IDs (CRITICAL 9.8, actively exploited in the
    wild, fixed in 6.9.2 / 6.10.1). The second
    type-confusion case in the series, after Rucio #100397.
47. [Forty-Seven Token Thefts, One Missing Control](autogpt-hardcoded-secrets-token-forgery-dpop-analysis.md)
    — Two AutoGPT Platform CVEs, one shipped default file:
    CVE-2026-130169 (CRITICAL 10.0 — a publicly known
    hardcoded JWT verification key in `.env.default` forges
    tokens for any user or admin) and CVE-2026-132257
    (HIGH 8.2 — a hardcoded Fernet key encrypts every
    user's stored OAuth tokens, decryptable by anyone with
    database read access), both fixed in 0.8.0. The
    forgery family's fourteenth occurrence, and the
    stored-token disclosure family's return.
48. [Forty-Eight Token Thefts, One Missing Control](kerberos-agent-hardcoded-jwt-forgery-dpop-analysis.md)
    — CVE-2026-135208: Kerberos Agent before 3.14.4 fell
    back to the hard-coded JWT key `TOBECHANGED`, so an
    unauthenticated attacker signs HS256 admin tokens with
    arbitrary username and role claims (CRITICAL 9.8,
    fixed in 3.14.4) — the forgery family's fifteenth
    occurrence, and its most literal: the secret announces
    itself as a to-do item.
49. [Forty-Nine Token Thefts, One Missing Control](pomerium-mcp-token-endpoint-refresh-redemption-dpop-analysis.md)
    — CVE-2026-135300: Pomerium 0.30.0–before 0.34.0
    skipped client secret verification at its MCP token
    endpoint, so an intercepted authorization code or
    refresh token redeemed with any secret yields the
    victim's access tokens (HIGH 7.4, fixed in 0.34.0).
    The misdelivery family's ninth outing — and the first
    to arrive at a token endpoint itself.
50. [Fifty Token Thefts, One Missing Control](wingftp-predictable-session-id-dpop-analysis.md)
    — CVE-2026-135171: Wing FTP Server before 8.2.8
    derived session identifiers from process, time,
    ServerID, and client IP state, and offered a validity
    oracle to enumerate them — replay a live session and
    you are the administrator, Lua console included
    (HIGH 8.1, fixed in 8.2.8). The forgery family's
    sixteenth occurrence, and the second
    predictable-session-identifier specimen after FlowIntel.
51. [Fifty-One Token Thefts, One Missing Control](dreamehome-idor-token-theft-dpop-analysis.md)
    — Three DreameHome CVEs from one research batch, all
    the same missing ownership check: CVE-2026-49964
    (HIGH 7.1 — an Agora RTC token for another user's
    device, joining its live-video channel), CVE-2026-49960
    (MEDIUM 6.5 — another user's Meari camera-platform
    session credentials, live video, microphone, and stored
    recordings), and CVE-2026-49961 (MEDIUM 6.5 — another
    device's MQTT status topic, including the session key
    for encrypted video). Retrospective disclosure: the
    cloud API was fixed 2026-10-14 and the MQTT broker
    2026-10-26, six weeks before the CVEs published.
52. [Fifty-Two Token Thefts, One Missing Control](redvector-hardcoded-api-token-dpop-analysis.md)
    — CVE-2026-136168: RedVector before 8.1.0 ships the hard-coded default
    bearer token `redvector-dev-token`; unauthenticated attackers replay the
    public string to `/api/python/execute` for remote code execution as the
    server user — and permissive CORS lets a malicious web page drive a
    loopback instance the same way (HIGH 8.8, CWE-1392, fixed in 8.1.0).
    The Vanus #12 shape, with a nastier delivery channel.
53. [Fifty-Three Token Thefts, One Missing Control](webmin-cleartext-session-id-dpop-analysis.md)
    — CVE-2026-134647: Webmin through 2.670 sends cluster RPC traffic
    over raw TCP despite SSL configuration, so a network-positioned
    attacker reads the session ID — and the `remote_eval` payloads
    riding with it — or alters calls to execute code as root on managed
    servers (HIGH 7.5, fixed by commits `63666bd6` / `aca80423`). The
    cleartext-theft family's fourth outing.
54. [Fifty-Four Token Thefts, One Missing Control](jspwiki-session-fixation-dpop-analysis.md)
    — CVE-2026-78114: Apache JSPWiki 2.10–3.0.0 never replaced the
    session identifier on login, so an attacker who set a known session
    ID in a victim's browser kept it after the victim logged in
    (CRITICAL 10.0, CWE-384, fixed in 3.0.1 / 2.12.6). Session
    fixation, second outing after Shiro #39.
55. [Fifty-Five Token Thefts, One Missing Control](openimis-jwt-signing-key-disclosure-dpop-analysis.md)
    — Two openIMIS CVEs, one flaw class: CVE-2026-82491 and
    CVE-2026-82492 (HIGH 8.8 ×2) let an authenticated user with a
    single ordinary read right traverse dotted relation paths to
    another user's JWT signing key (`user_created.i_user.private_key`)
    and forge valid sessions for any account, administrators included
    — surviving password reset, with no failed-login event (fixed in
    Release 2026-10). The forgery family's seventeenth occurrence.
56. [Fifty-Six Token Thefts, One Missing Control](gitlab-session-cookie-disclosure-dpop-analysis.md)
    — CVE-2026-119452: GitLab CE/EE 13.7.0–19.4.11 / 19.5.9 / 19.6.2
    let a Maintainer obtain another user's authenticated session cookie
    through improper session storage in the dependency proxy
    authentication flow (MEDIUM 6.7, fixed in 19.4.11 / 19.5.9 /
    19.6.2). The session-cookie replay shape, in its most ordinary
    clothes — an insider flaw, but a stolen cookie is still an
    account.
57. [Fifty-Seven Token Thefts, One Missing Control](equinox-hardcoded-jwt-secret-dpop-analysis.md)
    — CVE-2026-136733: EduardoPires/EquinoxProject ships its JWT
    signing key (`fmFGn5agHZkuG2N0e1zaEJIQtGVoNN5P`) in
    `appsettings.Development.json` — and Staging and Testing — with no
    startup warning, so anyone who reads the repo forges any user's
    JWT (HIGH 7.3, CWE-259). Retrospective disclosure: issue #219 was
    filed 2026-06-16, still unanswered, and the secret is still in
    the repository. The forgery family's eighteenth occurrence.
58. [Fifty-Eight Token Thefts, One Missing Control](teracom-predictable-session-cookie-dpop-analysis.md)
    — CVE-2026-137086: Teracom TCW122B-CM firmware before 4.07 derives
    its 32-bit session cookie from a tick counter, so an unauthenticated
    remote attacker predicts or brute-forces it from uptime and login
    timing and hijacks administrator sessions (HIGH 8.1, fixed in
    4.07). The forgery family's nineteenth occurrence, and its third
    predictable-session-identifier specimen after FlowIntel #45 and
    Wing FTP #50.
59. [Fifty-Nine Token Thefts, One Missing Control](gogs-session-fixation-dpop-analysis.md)
    — CVE-2026-52803: Gogs never regenerates the session ID after
    login, so an attacker who forces a victim to use a known session
    ID hijacks the account the moment the victim authenticates (HIGH
    7.6, CWE-384, fixed in 0.15.0). Session fixation, third outing
    after Shiro #39 and JSPWiki #54.
60. [Sixty Token Thefts, One Missing Control](seppmail-hardcoded-fallback-secret-dpop-analysis.md)
    — CVE-2026-124843: SEPPmail Secure Email Gateway before 15.1.2
    falls back to a source-visible hard-coded secret for legacy GINA
    token cryptography whenever appliance key material cannot load,
    so a remote attacker forges accepted account tokens — and
    decrypts Large File Transfer content — with no credential at all
    (CRITICAL 9.2, CWE-321, fixed in 15.1.2). The forgery family's
    twentieth occurrence.
61. [Sixty-One Token Thefts, One Missing Control](nanobot-codex-oauth-token-interception-dpop-analysis.md)
    — CVE-2026-137463: nanobot's OpenAI Codex provider retried
    authenticated requests without TLS certificate or hostname
    verification, so a network attacker could impersonate the
    endpoint and steal the ChatGPT OAuth bearer token (HIGH 7.4,
    fixed in 0.4.1). The misdelivery family's tenth outing, closest
    kin to agentjido #18.
62. [Sixty-Two Token Thefts, One Missing Control](budibase-invite-code-theft-dpop-analysis.md)
    — CVE-2026-137500: Budibase lets any non-admin Creator read
    every pending invite's secret bearer code — email and roles up
    to `admin.global` included — and the public accept endpoint
    mints the invited identity with an attacker-chosen password and
    no proof-of-email (HIGH 7.2, fixed in 4.0.0). The
    stolen-bearer family's first invite-code specimen.
63. [Sixty-Three Token Thefts, One Missing Control](coder-session-token-leak-dpop-analysis.md)
    — CVE-2026-137546: Coder's `coder open app` substituted the
    user's real session token into template-defined external app
    URLs without checking scheme or destination, so a template
    author could collect any opener's session token — shared users
    and helping admins included — and act as them until expiry
    (MEDIUM 6.1, fixed in 2.39.1 and four support lines). The
    stolen-session-token replay shape, previously #5, #7, #10, #56.
64. [Sixty-Four Token Thefts, One Missing Control](hardcoded-jwt-default-keys-batch-dpop-analysis.md)
    — Eight hardcoded-JWT-signing-key CVEs, all HIGH 7.3 (CNA),
    published across 2026-11-28/29 from one reporter's July batch:
    EvalAI, SonicJS, sponge, shopizer, gpmall, aurora (HS256) plus
    Spring-Cloud-Platform (RS256) and Marmotedu iam — the forgery
    family's twenty-first occurrence, and its first batch outing.
65. [Sixty-Five Token Thefts, One Missing Control](mendix-oidc-introspection-jti-forgery-dpop-analysis.md)
    — Mendix OIDC Provider's introspection endpoint matched the
    `jti` and never verified the signature, so an unauthenticated
    attacker with one active token's `jti` self-signs any JWT into
    a victim's session — CVE-2026-124981 (HIGH 8.7 / CVSS 4.0 9.4,
    CWE-347, Siemens SSA-545865), fixed in V4.3.0 / V6.0.0. The
    forgery family's twenty-second occurrence, and a new variant:
    the verifier checked the wrong thing.
66. [Sixty-Six Token Thefts, One Missing Control](hcl-enclave-jwt-verification-bypass-dpop-analysis.md)
    — Two verifiers that verified nothing, published the same day:
    HCL Hive Telco Observability accepted `alg: none` JWTs
    (CVE-2026-56476, HIGH 7.5, KB0135558) and Enclave OS Mini's
    `verify_oidc_token` decoded OIDC payloads without ever checking
    the signature (CVE-2026-137018, CRITICAL 9.8,
    GHSA-322v-xwfj-63cm), letting a self-minted token forge any
    `sub`/`roles` and export vault key material — fixed in base
    v0.25.0 / vault v0.33.0. The forgery family's twenty-third
    occurrence.
67. [Sixty-Seven Token Thefts, One Missing Control](fortra-eft-predictable-session-token-dpop-analysis.md)
    — Fortra's Globalscape EFT generated web session tokens from a
    predictable PRNG, so an authenticated attacker could recover
    the generator state and predict another user's live session
    token (CVE-2026-126783, MEDIUM 6.8, CWE-338, FI-2026-020; the
    advisory names no affected or fixed version). The forgery
    family's twenty-fourth occurrence, and its fourth
    predictable-session specimen.
68. [Sixty-Eight Token Thefts, One Missing Control](hermes-agent-dashboard-session-token-theft-dpop-analysis.md)
    — NousResearch's Hermes Agent trusted any page on another
    localhost port for CORS and WebSockets, so attacker content
    could read the dashboard session token from `GET /` and spend
    it on `/api/ws` — `shell.exec` and file reads included
    (CVE-2026-140425, HIGH 7.3 / 7.0, CWE-1385, fixed in 0.22.7).
    The stolen-session-token replay shape, closest kin to Cloud
    Shell #14 — and the case where the origin boundary is exactly
    what makes sender binding hold.
69. [Sixty-Nine Token Thefts, One Missing Control](filestash-mcp-oauth-session-token-theft-dpop-analysis.md)
    — Filestash's MCP OAuth flow never validated `redirect_uri`,
    so a crafted `/mcp/authorize` link let an attacker capture
    the authorization code and exchange it at `/mcp/token` for
    the victim's session token (CVE-2026-142275, HIGH 8.1,
    CWE-601, fixed in commit `a634722`). The
    stolen-session-token replay shape, seventh outing — and the
    first time the theft arrives through the MCP authorization
    flow itself.
70. [Seventy Token Thefts, One Missing Control](zoraxy-zorxauth-sso-session-code-theft-dpop-analysis.md)
    — Zoraxy's ZorxAuth SSO gateway took an unvalidated
    `redirect` parameter, so a gateway link could leak a
    logged-in victim's one-time session code to an
    attacker-controlled host for redemption and session hijack
    (CVE-2026-142296, HIGH 8.1 / 8.6, CWE-601; no fixed version
    named, latest release still v3.3.5). The
    stolen-session-credential replay shape, eighth outing —
    the leaked artifact is the session credential itself, not
    an OAuth code, so the Umbraco #117553 filter does not apply.
71. [Seventy-One Token Thefts, One Missing Control](kiali-tracing-serviceaccount-token-disclosure-dpop-analysis.md)
    — Kiali's `/api/tracing/check` sent its own ServiceAccount
    token — cluster-wide permissions included — to any
    caller-supplied destination URL, and returned the real
    tracing credential for the literal placeholder
    (CVE-2026-136612, HIGH 8.8, fixed in Kiali 2.17.17 /
    RHSA-2026:107028). The token-misdelivery family, eleventh
    outing.
72. [Seventy-Two Token Thefts, One Missing Control](superagent-redirect-credential-leak-dpop-analysis.md)
    — Superagent's `_redirect` forwarded `Authorization`,
    `Cookie`, and `Proxy-Authorization` to a different origin
    on redirect, so an attacker-controlled server in a redirect
    chain could capture bearer tokens (CVE-2026-142211,
    MEDIUM 5.9; no fixed version, latest npm still 10.4.2).
    The token-misdelivery family, twelfth outing — the textbook
    case, and one of a four-library redirect-credential cluster
    with axios, follow-redirects, and HTTP::Tiny.
73. [Seventy-Three Token Thefts, One Missing Control](axios-redirect-credential-leak-dpop-analysis.md)
    — Axios's Node.js HTTP adapter forwarded caller-supplied
    `Authorization` and `Cookie` headers to attacker-controlled
    subdomains on redirect, because follow-redirects treats a
    subdomain as credential-safe (GHSA-96x6-9jq2-jqcp, HIGH 8.2,
    published 2026-11-28, fixed in 0.35.0 / 1.21.0; no CVE assigned
    yet). The token-misdelivery family, thirteenth outing — the
    second series entry from the four-library redirect-credential
    cluster #72 named, and its sharpest specimen: the boundary was
    drawn at a hostname suffix, on purpose, in writing, and tested.
74. [Seventy-Four Token Thefts, One Missing Control](salt-eauth-token-enumeration-dpop-analysis.md)
    — Salt's eauth token directory was world-listable and each
    token file was named with the bearer token value, so any local
    user on the master could enumerate live tokens and authenticate
    as their owners; a sibling cache-runner flaw let an authenticated
    user read or forge eauth token data (CVE-2026-47798 and
    CVE-2026-47805, both HIGH 8.8, fixed in 3006.31 / 3007.18 /
    3008.6). The stored-token replay family in its purest form —
    the filename is the credential — and the forgery family's
    twenty-fifth outing.
75. [Seventy-Five Token Thefts, One Missing Control](ibm-concert-token-signature-verification-dpop-analysis.md)
    — IBM Concert 1.0 through 3.0.1.1 did not properly verify token
    signatures, so a remote, unauthenticated attacker could bypass
    security restrictions with a forged token (CVE-2026-119356,
    CRITICAL 9.1, CWE-345; no fixed version confirmed as of
    2026-12-03). The verifier-that-verifies-nothing family, fourth
    member after Kafka, HCL, and Enclave — and the forgery family's
    twenty-sixth outing.
76. [Seventy-Six Token Thefts, One Missing Control](axios-oras-token-misdelivery-dpop-analysis.md)
    — Axios's `combineURLs()` let a backslash- or tab-prefixed path
    redirect a browser request to an attacker-chosen host carrying
    the app's default bearer headers (CVE-2026-144616, MEDIUM 5.3,
    fixed 0.36.0 / 1.22.0), and ORAS .NET's auth client followed a
    server-supplied `realm` URL and posted refresh tokens and
    passwords to it (CVE-2026-77461, MEDIUM 6.5, GHSA-vm4m-r64f-3qvx,
    fixed 0.6.0). The token-misdelivery family, fourteenth and
    fifteenth outings — the client itself hands the token over.
77. [Seventy-Seven Token Thefts, One Missing Control](dotcms-api-token-disclosure-dpop-analysis.md)
    — dotCMS's API-token endpoint let any authenticated back-end
    user with Users-tool access retrieve any other user's working
    API-token JWT — including administrators' — and act with that
    account's full rights (CVE-2026-126098, HIGH 8.7, fixed
    26.11.02-01, endpoint removed). The stored-token replay family:
    the token is live, the check is missing, and the string is the
    identity.
78. [Seventy-Eight Token Thefts, One Missing Control](wukongim-default-jwt-secret-forgery-dpop-analysis.md)
    — WuKongIM's manager server, bound to 0.0.0.0:5300 by default,
    verified any HS256 token signed with the public default secret
    `secret_wukongim` and accepted any non-empty `username`, so an
    unauthenticated attacker could forge a token offline and read
    any user's messages, enumerate every connection, and kick users
    off the cluster (CVE-2026-145558, HIGH 8.6, affected
    2.0.8-20241129 through 2.2.5-20260422; upstream PR #1167 warns
    on known defaults in v3, no fixed release named yet). The
    forgery family, twenty-seventh outing — and the purest form of
    "the string is the identity": the identity itself is minted
    offline.
79. [Seventy-Nine Token Thefts, One Missing Control](onlyoffice-workspace-default-signing-key-forgery-dpop-analysis.md)
    — ONLYOFFICE Workspace 12.8.0 and earlier signed every
    authentication token with the same shared default key, so an
    unauthenticated attacker who knows the key can forge tokens for
    any user, including administrators (CVE-2026-142118, CRITICAL
    9.8, CWE-321, fixed in 12.9.0, which rotates every installation
    to a per-install unique key and forces re-login). The forgery
    family, twenty-eighth outing — the most widely deployed product
    in the family so far, and the key was shared in silence until
    the release notes said so.
80. [Eighty Token Thefts, One Missing Control](komodo-default-jwt-secret-forgery-dpop-analysis.md)
    — Komodo 1.13.0–2.3.4 shipped a published default for the secret
    signing its login tokens, so an unauthenticated attacker can
    forge login tokens for any user including the internal System
    user (CVE-2026-133538, CRITICAL 9.8, CWE-1392); and the same
    release sent login tokens in cleartext when Core was exposed
    over plain HTTP (CVE-2026-133543, MEDIUM 6.8, CWE-319, reusable
    up to 24 hours). The forgery family, twenty-ninth outing, and
    the cleartext family, fifth outing — two routes to the same
    string, one at issuance and one in transit.
81. [Eighty-One Token Thefts, One Missing Control](maxkey-default-rsa-key-forgery-dpop-analysis.md)
    — MaxKey 4.1.12 and earlier shipped its official image with the
    full default `maxkey_rsa` RSA private key inside
    `loginjwkkeystore.jwks`, and `/sign/login/jwt` verifies
    externally supplied JWTs against it, so an unauthenticated
    attacker can sign a login token offline for any existing enabled
    user, including `admin` (CVE-2026-96783, CRITICAL 10.0, CWE-321,
    reproduced against the official image by Tencent Xuanwu Lab's
    XlabAI Team; no fixed version named yet). The forgery family,
    thirtieth outing — and the victim is the identity system itself,
    the front door of every system that trusts MaxKey as its login.
82. [Eighty-Two Token Thefts, One Missing Control](dootask-3des-session-token-forgery-dpop-analysis.md)
    — DooTask 0.25.39–1.11.0 encrypted session tokens with a
    hard-coded 3DES-ECB key, deterministically, with no nonce or MAC,
    so anyone who knows a target's userid, email, encrypt salt, and
    last login time can compute the token (CVE-2026-146610, HIGH
    8.1, CWE-321); and the work-report API hands those exact inputs
    to any ordinary user who names the target as a recipient
    (CVE-2026-146609, MEDIUM 6.5). The forgery family,
    thirty-first outing — a closed loop, from leak to computed token
    to administrator, with one ordinary account.
83. [Eighty-Three Token Thefts, One Missing Control](hex-oauth-token-misdelivery-dpop-analysis.md)
    — hex_core 0.19.0–0.22.0 sent the user's Hex.pm OAuth token to
    the API of any configured repository with no API key of its own,
    along with the refresh token and the two-factor code on demand —
    and the same for a CI job's OIDC workload identity token
    (CVE-2026-141265, HIGH 7.1, CWE-201, fixed in hex_core 0.22.0,
    GHSA-jpr7-62cv-j99c). The misdelivery family, sixteenth outing —
    the theft is total, not partial: the complete credential set,
    delivered by the victim's own tooling.
84. [Eighty-Four Token Thefts, One Missing Control](feathers-oauth-redirect-access-token-leak-dpop-analysis.md)
    — Feathers `@feathersjs/authentication-oauth` 5.0.40–5.0.52 let
    a crafted `redirect` parameter turn a relative `oauth.redirect`
    into a protocol-relative URL, sending the victim's browser to an
    attacker host with the Feathers JWT access token in the URL
    fragment (CVE-2026-146579, MEDIUM 6.8, CWE-601, fixed in 5.0.53).
    The stolen-session-credential replay family, ninth outing — the
    hole is two characters wide, and the relative redirect is the
    normal configuration.
85. [Eighty-Five Token Thefts, One Missing Control](sylius-paypal-oauth-token-leak-dpop-analysis.md)
    — The Sylius PayPal Plugin's unauthenticated refund webhook
    accepted a resource URL from the request body and fetched it
    carrying the merchant's live PayPal OAuth 2.0 access token, so
    an attacker captures the token and can call PayPal's API as the
    merchant — and the same request makes the plugin issue a real
    refund with the merchant's own credentials (CVE-2026-97388,
    CRITICAL 10.0, CWE-918, fixed in 1.7.9 / 2.0.11,
    GHSA-68x5-h4fj-7x4j). The misdelivery family, seventeenth
    outing — the token is not the only thing stolen; it is the
    instrument of a second theft.

86. [Eighty-Six Token Thefts, One Missing Control](psono-sso-token-redirect-leak-dpop-analysis.md)
    — Psono Server Enterprise Edition through 7.4.3 leaked SSO
    login token identifiers through unvalidated return URLs (SAML
    RelayState, CVE-2026-147394, HIGH 8.1; OIDC empty-string
    prefix check, CVE-2026-147395, HIGH 8.1), and the Android app
    received callbacks on a squattable custom URI scheme
    (CVE-2026-147393, HIGH 7.1) — and redemption accepted a
    caller-generated session key without binding to the browser
    that authenticated. The stolen-session-credential replay
    family, tenth outing — the design already binds the session
    to a key; it just binds it to whoever shows up.
87. [Eighty-Seven Token Thefts, One Missing Control](autodesk-fusion-websocket-token-theft-dpop-analysis.md)
    — A malicious webpage could reach a running Autodesk Fusion's
    local WebSocket service and obtain the user's authentication
    tokens (CVE-2026-144308, HIGH 8.0, fixed in 2707.1.23;
    siblings CVE-2026-144222/144223 via add-in and WebView
    debugging). The stolen-session-credential replay family,
    eleventh outing — the cross-site local-service shape of #14,
    on the desktop.
88. [Eighty-Eight Token Thefts, One Missing Control](vendure-job-data-session-token-dpop-analysis.md)
    — Vendure before 3.7.3 serialized the full session, token
    included, into job data the Admin API served back, so a
    lower-privileged administrator could read and reuse a more
    privileged administrator's session token (CVE-2026-144487,
    HIGH 8.6, GHSA-32jm-mf7r-7qw5). The stored-token replay
    family — and 3.7.3 closes the API path while the token is
    still written to disk.
89. [Eighty-Nine Token Thefts, One Missing Control](watchguard-access-portal-session-cookie-dpop-analysis.md)
    — WatchGuard Fireware OS's Access Portal scoped its session
    cookie to the parent domain, so a sibling subdomain could
    collect and replay it (CVE-2026-88936, MEDIUM 5.3). The
    stolen-session-credential replay family, twelfth outing —
    the cookie-scope variant of #7.

90. [Ninety Token Thefts, One Missing Control](authorizer-redirect-token-theft-dpop-analysis.md)
    — Authorizer before 2.0.1 accepted an attacker-controlled
    `redirect_uri` on six auth endpoints without checking the
    configured `AllowedOrigins`, delivering password-reset,
    magic-link, and full session tokens (access, id, and
    refresh) to attacker-chosen destinations
    (CVE-2026-146404, HIGH 8.6, GHSA-x3f4-v83f-7wp2). The
    token-misdelivery family, redirect form — the allowlist
    existed; six endpoints never called it.
91. [Ninety-One Token Thefts, One Missing Control](skilltree-inception-token-idor-dpop-analysis.md)
    — SkillTree before 4.6.1 let any authenticated user mint
    a JWT carrying another user's full authorities, root
    included, by naming them in the Inception token
    endpoint's path (CVE-2026-92148, HIGH 8.8,
    GHSA-gx26-q78q-6hxr). The other-user's-token family,
    issuance-on-demand variant of #77 and #88.

92. [Ninety-Two Token Thefts, One Missing Control](platformatic-mcp-oauth-redirect-token-leak-dpop-analysis.md)
    — @platformatic/mcp 1.1.0 through before 2.5.3 let an
    unauthenticated attacker steal a victim's OAuth access
    token through an unvalidated `redirect_uri`: the
    `/oauth/callback` handler appended the token to an
    attacker-controlled URL (CVE-2026-149207, HIGH 7.5,
    GHSA-2895-p8wj-5w38). The token-misdelivery family,
    nineteenth outing — the MCP framework's own OAuth
    flow, and the direct sibling of Authorizer #90.
    Retrospective CVE publication: advisory 2026-10-07,
    fix 2.5.3 released 2026-10-05.
93. [Ninety-Three Token Thefts, One Missing Control](newclaw-dashboard-token-forgery-dpop-analysis.md)
    — NewClaw's dashboard signed session tokens with an
    HMAC key falling back to a publicly known value when
    `DASHBOARD_PASSWORD` was unset, so a remote attacker
    forged a bearer cookie token offline (CVE-2026-96779,
    CRITICAL 9.8, GHSA-jpx8-29mp-v4hw, fixed in 2.0.1).
    The forgery family, thirty-second occurrence.
    Retrospective CVE publication: advisory 2026-07-20,
    fix 2.0.1 released 2026-07-21.
94. [Ninety-Four Token Thefts, One Missing Control](wcpos-pos-login-token-disclosure-dpop-analysis.md)
    — WCPOS 1.8.0–1.11.0 did not restrict the host of the
    redirect destination on its POS login page, sending
    the logged-in user's JWT API access tokens to an
    attacker-controlled site (CVE-2026-137720, HIGH 7.5,
    WPScan CVSS 8.1, fixed in 1.11.1). The
    token-misdelivery family, twentieth outing — the
    third unvalidated redirect in a week, and the till
    is the account that gets taken.
95. [Ninety-Five Token Thefts, One Missing Control](taskview-cors-refresh-token-theft-dpop-analysis.md)
    — Taskview Community before 1.57.0 accepted the
    `null` origin with credentials, so an attacker's
    sandboxed iframe could read a victim's refresh-token
    responses cross-origin and steal access and refresh
    tokens (CVE-2026-149212, HIGH, GHSA-p7h5-m7pj-2vq3).
    The stolen-bearer family, CORS form — the refresh
    token is the prize, and binding its redemption to a
    client key is where sender constraint pays longest.
    Retrospective CVE publication: fix commit 2026-10-04,
    advisory 2026-11-14.
96. [Ninety-Six Token Thefts, One Missing Control](craftcms-graphql-token-disclosure-dpop-analysis.md)
    — Craft CMS let an unauthenticated attacker run
    arbitrary SQL through its public GraphQL endpoint and
    read every table, including users' password hashes and
    GraphQL access tokens (CVE-2026-149920, CRITICAL 9.8,
    GHSA-vr5f-x4ch-vcpx, fixed in 4.18.10 / 5.12.6 /
    6.0.0-beta.4). The stored-token replay family — with
    the honest boundary stated plainly: DPoP does not fix
    SQL injection, but a sender-bound token survives even
    a total database read. Details embargoed until
    2027-01-04.
97. [Ninety-Seven Token Thefts, One Missing Control](grav-form-session-id-disclosure-dpop-analysis.md)
    — Grav 2.0.0 through before 2.2.35 named a form's
    pending-upload folder after the visitor's raw PHP
    session id and wrote that path into the saved entry,
    so a publisher could read a super admin's session id
    and replay it (CVE-2026-149469, HIGH,
    GHSA-535p-q4f5-hc5c, fixed in 2.2.35). The
    stolen-session-credential replay family, thirteenth
    outing — the credential, filed as paperwork.

98. [Ninety-Eight Token Thefts, One Missing Control](bruno-github-token-clone-host-dpop-analysis.md)
    — Bruno v3.3.0 through v4.3.0 attached the user's
    GitHub token to any clone URL without a host check, so
    a `bruno://` deep link to an attacker's server captured
    the token as HTTP Basic credentials on Clone
    (CVE-2026-150266, HIGH 8.6, GHSA-rgp4-7xcc-wmvq, fixed
    in v4.4.0). The token-misdelivery family — the client
    mails the credential to whoever owns the link.
99. [Ninety-Nine Token Thefts, One Missing Control](mcp-inspector-ema-credential-forwarding-dpop-analysis.md)
    — The official MCP Inspector's EMA (SEP-990) pipeline
    followed cross-origin 307/308 redirects with token
    request bodies, accepted plaintext `http://` token
    endpoints, and sent pre-configured credentials without
    issuer pinning (GHSA-29xf-gpc8-j9v3, MEDIUM, fixed in
    2.19.0; no CVE). The MCP ecosystem's own reference
    tooling, repeating the series' core shape.
100. [One Hundred Token Thefts, One Missing Control](pangolin-browser-gateway-token-disclosure-dpop-analysis.md)
    — Pangolin 1.19.3 before 1.27.2 trusted a
    client-supplied `p-host` header on its browser-gateway
    pages with no session or resource check, so an
    unauthenticated client could read another
    organization's decrypted gateway `authToken` plus its
    internal IP and port (CVE-2026-149952, HIGH 8.7,
    GHSA-644r-xxfr-r2cx, fixed in 1.27.2). Encrypted at
    rest, decrypted for whoever asked.
101. [One Hundred One Token Thefts, One Missing Control](incus-token-disclosure-dpop-analysis.md)
    — Incus before 7.7.0 handed its webui proxy token to
    the browser on a command line any local user could
    read (CVE-2026-150324, HIGH 7.3), and returned the
    complete server configuration — OpenFGA admin token
    included — to read-only viewers (CVE-2026-150331,
    CRITICAL 9.0). The disclosed-token replay family,
    twice in one batch; the sibling OIDC-audience flaw is
    explicitly not claimed.
102. [One Hundred Two Token Thefts, One Missing Control](seafile-sqli-admin-token-dpop-analysis.md)
    — Seafile Seafevents through 13.0.32 / 14.0.12 let an
    authenticated legacy-wiki owner inject SQL through
    crafted Markdown filenames and read administrator API
    tokens back through smart-links (CVE-2026-150206,
    HIGH 8.7). The stored-token replay family,
    SQL-injection form — DPoP does not fix the injection;
    it keeps the read from minting administrators.
103. [One Hundred Three Token Thefts, One Missing Control](fossbilling-csv-export-api-token-dpop-analysis.md)
    — FOSSBilling 0.4.0 through 0.8.5 let export-only
    staff pull `pass`, `salt`, and reusable `api_token`
    columns for arbitrary clients through CSV export,
    bypassing the view/manage-keys permission boundary
    (CVE-2026-103924, HIGH 8.4, GHSA-7g99-jmf3-w4gx, fixed
    in 0.8.6). A spreadsheet of live identities.

104. [One Hundred Four Token Thefts, One Missing Control](hanko-default-secret-oauth-state-forgery-dpop-analysis.md)
    — Hanko before 3.2.2 ran on a hard-coded default
    `secret_keys` value when none was configured; the
    public key encrypts third-party OAuth state, so an
    unauthenticated attacker could forge state with a
    chosen `redirect_to`/`code_verifier`, capture the
    victim's one-time `hanko_token`, and redeem it for a
    full session (CVE-2026-150644, HIGH 8.6,
    GHSA-f69f-xmgp-jr7p, fixed in 3.2.2).
105. [One Hundred Five Token Thefts, One Missing Control](external-secrets-sa-token-misdelivery-dpop-analysis.md)
    — External Secrets Operator for Red Hat OpenShift
    could be configured by a secret-managing tenant to
    send the controller's own service account token to an
    attacker-controlled destination, yielding cluster
    administrator privileges (CVE-2026-130877, CRITICAL
    9.9). The token-misdelivery family at cluster-admin
    altitude.
106. [One Hundred Six Token Thefts, One Missing Control](openemr-onetime-token-replay-dpop-analysis.md)
    — OpenEMR 7.0.1 before 8.4.0 stored
    `enforce_onetime_use`/`max_access_count` on its
    patient-portal tokens and never enforced either, so
    a captured `service_auth` token replayed until
    expiry — 14 days in the invoice flow — minting fresh
    portal sessions over PHI (CVE-2026-150666, HIGH 8.3,
    GHSA-xg3m-9pfq-c8r6, fixed in 8.4.0).

107. [One Hundred Seven Token Thefts, One Missing Control](yurunhttp-redirect-cookie-misdelivery-dpop-analysis.md)
    — YurunHttp before 5.1.1 forwarded `Authorization`
    headers, basic credentials, and cookies to
    cross-host redirect targets, and its cookie jar
    sent host-only session cookies to every host the
    client contacted (CVE-2026-151178, HIGH 8.2;
    CVE-2026-151179, HIGH 8.3; fixed in 5.1.1). The
    token-misdelivery family, doubled, in the
    PHP/Swoole ecosystem.
108. [One Hundred Eight Token Thefts, One Missing Control](sharefile-wopi-token-forgery-dpop-analysis.md)
    — Progress ShareFile Storage Zones Controller
    6.0.0–6.0.3 insufficiently verified WOPI access
    token authenticity, so a remote unauthenticated
    attacker could forge tokens and read or modify
    resources (CVE-2026-133833, CRITICAL 9.1; fixed
    in V6.1.x / v5.12.8). The token-forgery family at
    enterprise altitude.
109. [One Hundred Nine Token Thefts, One Missing Control](avideo-public-token-restreamer-dpop-analysis.md)
    — WWBN AVideo's Live plugin accepted a token
    rendered on public pages, bound to no user and no
    purpose, as authentication for its restreamer and
    RTMP control endpoints (CVE-2026-151497, HIGH
    8.8, GHSA-m85x-4fv7-xcwp, fixed in 29.10.0).

110. [One Hundred Ten Token Thefts, One Missing Control](grails-oauth-callback-token-theft-dpop-analysis.md)
    — Apache Grails Spring Security REST accepted any
    OAuth `callback` URL and redirected the browser
    there with a newly issued REST access token
    appended, delivering the victim's token to an
    attacker-chosen site (CVE-2026-129108, disclosed
    2026-12-15; fixed in Grails 7.0.18 / 7.1.8 /
    7.2.5 / 8.0.1).
111. [One Hundred Eleven Token Thefts, One Missing Control](mcp-atlassian-bearer-forwarding-dpop-analysis.md)
    — mcp-atlassian's attachment-download tools
    forwarded the service Bearer token and custom
    secret headers to off-origin URLs named by
    attachment metadata or redirects
    (CVE-2026-152952, CRITICAL 9.3; CVE-2026-152962,
    HIGH 8.7; fixed before 0.24.1). The
    token-misdelivery family, MCP edition.
112. [One Hundred Twelve Token Thefts, One Missing Control](grails-encrypted-jwt-forgery-dpop-analysis.md)
    — Apache Grails Spring Security REST accepted
    JWTs encrypted to the application's RSA public
    key without any signature, so anyone could
    authenticate as any user where encrypted JWTs
    were enabled (CVE-2026-129701, CRITICAL 9.8;
    fixed in Grails 7.0.18 / 7.1.8 / 7.2.5 / 8.0.1).

113. [One Hundred Thirteen Token Thefts, One Missing Control](grizzly-redirect-credential-forwarding-dpop-analysis.md)
    — Eclipse Grizzly Async HTTP Client forwarded the
    original request's `Authorization` and
    `Proxy-Authorization` headers, cookies, and
    authentication realm to cross-origin redirect
    targets, delivering bearer <redacted> to
    attacker-chosen hosts (CVE-2026-104654, HIGH 8.2;
    fixed in 5.0.1). The token-misdelivery family,
    Java HTTP-client edition.
114. [One Hundred Fourteen Token Thefts, One Missing Control](boruta-code-as-access-token-dpop-analysis.md)
    — boruta's token cache keyed codes and access
    tokens by value alone and never checked the type
    on a cache hit, so an unexchanged authorization
    code worked as a bearer access token with no
    client secret or PKCE verifier (CVE-2026-147604,
    HIGH 7.6, GHSA-chcp-63fg-cmh2; fixed in 2.3.9).
115. [One Hundred Fifteen Token Thefts, One Missing Control](mendix-signin-token-disclosure-dpop-analysis.md)
    — Mendix Forgot Password stored its auto-sign-in
    token where unauthenticated callers could read
    it; polling the table during a victim's reset
    yielded a live token and the account
    (CVE-2026-152677, CVSS v4.0 8.6, Siemens
    SSA-282898; fixed in V6.6.0).

116. [One Hundred Sixteen Token Thefts, One Missing Control](waline-oauth-redirect-jwt-theft-dpop-analysis.md)
    — Waline's OAuth callback appended the freshly
    issued JWT to an unvalidated caller-supplied
    `redirect` URL, mailing the bearer string to an
    attacker server (CVE-2026-154829, HIGH 8.6,
    GHSA-6g53-h3wf-jm7j; fixed in 1.43.7). The
    token-misdelivery family, redirect form.
117. [One Hundred Seventeen Token Thefts, One Missing Control](stump-oidc-redirect-token-theft-dpop-analysis.md)
    — Stump's OIDC authorize endpoint carried a
    caller-supplied `redirect_uri` in client-controlled
    state, delivering the victim's access and refresh
    tokens to an attacker site (CVE-2026-155354,
    HIGH 8.6, GHSA-5j22-3mrq-ffx4; fixed in 0.1.15).
118. [One Hundred Eighteen Token Thefts, One Missing Control](wrenam-cdsso-token-post-dpop-analysis.md)
    — Wren:AM's CDSSO servlet auto-posted the user's
    SSO token ID to an unverified `goto` URL, handing
    the session to whoever named the destination
    (CVE-2026-146980, HIGH 8.8, GHSA-gjr2-ph6j-4q4h;
    inherited from OpenAM).

119. [One Hundred Nineteen Token Thefts, One Missing Control](orjson-parser-claim-rewrite-dpop-analysis.md)
    — orjson's weak-hash key cache let a chosen key name
    collide with a cached one, so `orjson.loads` read a
    signed JWT payload `{"admin": false, ...}` as
    `{"admin": true}`: the signature held, the claims
    acted on were never signed (CVE-2026-111182,
    CVSS 8.2, CERT/CC VU#691395; no upstream fix).

120. [One Hundred Twenty Token Thefts, One Missing Control](a2a-java-cross-agent-bearer-disclosure-dpop-analysis.md)
    — the official A2A Java SDK keyed stored credentials by
    `(sessionId, securitySchemeName)` with no agent/origin
    binding, so a malicious agent advertising a trusted
    agent's public scheme name collected its bearer token
    and replayed it (GHSA-5v7g-8v7c-2wg5, Moderate,
    disclosed 2026-12-18). The advisory itself names sender
    constraints as a blast-radius bound.
121. [One Hundred Twenty-One Token Thefts, One Missing Control](coral-talk-oauth-redirect-token-theft-dpop-analysis.md)
    — Coral Talk's OAuth2 `redirectTo` validation rejected
    only values containing `//`, so a crafted login link
    delivered the victim's access token to an attacker host
    after Google/Facebook/OIDC sign-in (CVE-2026-155638,
    HIGH 8.6; fixed in 10.0.2).
122. [One Hundred Twenty-Two Token Thefts, One Missing Control](pdfmake-redirect-credential-forwarding-dpop-analysis.md)
    — pdfmake's `fetchUrl()` resent caller-supplied
    `Authorization`/`Cookie` headers to cross-origin
    redirect targets (CVE-2026-155673, HIGH 8.2 CVSS v4.0;
    0.3.8–0.3.16, patch commit, no fixed release named).
123. [One Hundred Twenty-Three Token Thefts, One Missing Control](agenta-default-auth-key-token-forgery-dpop-analysis.md)
    — Agenta's shipped `replace-me` placeholder was both
    the platform admin credential and the `Secret` token
    signing key when `AGENTA_AUTH_KEY` was unset or
    unchanged (CVE-2026-155908, CRITICAL 9.3,
    GHSA-8vcf-qp96-h3cw; fixed in 0.133.2).
124. [One Hundred Twenty-Four Token Thefts, One Missing Control](lxd-trust-token-capture-dpop-analysis.md)
    — LXD's `lxc remote add` skipped the trust token's
    certificate fingerprint under CA-valid TLS and
    `lxd-convert` reconnected without pinning the approved
    fingerprint, letting an attacker endpoint capture the
    bearer enrollment token and register their own client
    certificate (CVE-2026-135364 / CVE-2026-135371, HIGH
    8.3; fixed in 6.10.4 LTS candidate).

125. [One Hundred Twenty-Five Token Thefts, One Missing Control](onepassword-stolen-github-cli-token-dpop-analysis.md)
    — 1Password's November 2026 breach (root-cause
    report 2026-12-17): a fake-interview implant
    pivoted over SSH to a corporate Linux device and
    stole the developer's GitHub CLI OAuth token,
    replayed off-device to clone private repositories
    and tag a malicious release that reached
    production for 24 minutes; US account records
    downloaded, no vault data accessed. Entry #15's
    shape at a password manager — and the same week
    GitHub CLI made expiring tokens the default,
    which bounds a leaked token but not a stolen
    access/refresh pair.

126. [One Hundred Twenty-Six Token Thefts, One Missing Control](quay-token-scope-builder-jwt-realm-dpop-analysis.md)
    — Red Hat Quay, four token-binding failures in one
    registry (RHSA errata 2026-12-19): a read-only OAuth
    token exchanges for a full-rights v1 grant and can
    set the account password (CVE-2026-125930, HIGH 8.1);
    the OAuth authorization endpoint never compares
    requested scope with the authorizing credential's
    scopes (CVE-2026-125931, HIGH 8.1); quay-builder
    logs its registration JWT verbatim for anyone with
    log access to replay (CVE-2026-85461, HIGH 7.5); and
    the proxy-cache/mirror workers follow an upstream's
    `WWW-Authenticate` realm URL without boundary checks,
    disclosing stored registry credentials
    (CVE-2026-85472, HIGH 8.6).

127. [One Hundred Twenty-Seven Token Thefts, One Missing Control](snipe-it-pagination-bearer-leak-dpop-analysis.md)
    — Snipe-IT 8.8.0's sync adapters followed a next-page
    URL from the remote response body without
    re-validation, auth header still attached: a hostile
    upstream collects the configured credential at an
    arbitrary host — for the Intune adapter, a live
    Microsoft Graph OAuth token usable across the
    customer's tenant (CVE-2026-156143, HIGH 7.0 v4.0,
    GHSA-cf4m-f928-928g; fixed in 8.8.1). The base URL
    was validated at configuration time; the second hop
    never was.

128. [One Hundred Twenty-Eight Token Thefts, One Missing Control](tornado-oauth-callback-host-header-dpop-analysis.md)
    — Tornado's OAuth 1.0a helpers built the callback URL
    from the request `Host` header and signed it into the
    request token: a forged-Host login sends the verifier
    to the attacker, who completes the callback as the
    victim (CVE-2026-156148, HIGH 7.6 v4.0,
    GHSA-qg25-9j46-q7p4; fixed in 6.6.2). OAuth 2 mixins
    unaffected; the boundary is stated plainly — DPoP
    would not have saved an OAuth 1.0a flow, binding the
    callback to configuration would.

129. [One Hundred Twenty-Nine Token Thefts, One Missing Control](avideo-presence-broadcast-login-token-dpop-analysis.md)
    — AVideo's YPTSocket presence broadcast sent every
    anonymous client the full page URL of every logged-in
    user, including the 7-day `_user_hash_` login
    credential in app/webview URLs, replayable as the
    victim — administrators included (CVE-2026-156045,
    HIGH 7.6 v4.0, GHSA-8372-493j-w5px; fixed in
    29.11.0). The server automated the theft, on a timer,
    to everyone listening.

130. [One Hundred Thirty Token Thefts, One Missing Control](teable-default-jwt-secret-forgery-dpop-analysis.md)
    — Teable self-hosted signed and verified JWTs with
    a built-in secret from its public source whenever
    no secret was configured, and its Docker example
    shipped that way: anyone who knows a user or base
    ID mints an admin token offline
    (CVE-2026-70625, CRITICAL 9.2 v4.0). A log warning
    is not a control.

131. [One Hundred Thirty-One Token Thefts, One Missing Control](quay-bridge-operator-tls-token-capture-dpop-analysis.md)
    — quay-bridge-operator hard-coded TLS certificate
    verification off while carrying a Quay superuser
    token, even when configured to enforce secure
    connections: network interposition captures full
    registry admin (CVE-2026-85465, HIGH 7.4). The
    sequel to #126, taken off the wire.

132. [One Hundred Thirty-Two Token Thefts, One Missing Control](axios-proxy-env-token-interception-dpop-analysis.md)
    — axios read proxy environment variables through
    the prototype chain, so a polluted
    `Object.prototype.HTTP_PROXY` routes outbound
    requests — `Authorization` and `Cookie` included
    — through an attacker's proxy
    (GHSA-vwp8-gcp6-rrjw / CVE-2026-144328, HIGH;
    fixed in 1.22.0 / 0.36.0). Defaults are decisions.

133. [One Hundred Thirty-Three Token Thefts, One Missing Control](unstract-default-internal-key-tenant-dpop-analysis.md)
    — Unstract's shipped default internal API key
    authenticated the whole `/internal/` API while
    the tenant came from a caller-supplied header:
    one published string, every organisation
    (CVE-2026-156184; fixed in 0.207.0). A shared
    secret plus a caller-asserted identity is
    authentication theater.

134. [One Hundred Thirty-Four Token Thefts, One Missing Control](daptin-forged-jwt-cache-dpop-analysis.md)
    — Daptin's unauthenticated Olric cache could bind
    non-loopback by default, and forged `jwt` entries
    planted in it were accepted without signature
    validation: the attacker writes the verifier's
    verdict (CVE-2026-156554, CRITICAL 9.8; fixed in
    0.13.85). A cache that answers auth questions is
    part of the auth system.

135. [One Hundred Thirty-Five Token Thefts, One Missing Control](rhoai-serviceaccount-token-misdelivery-dpop-analysis.md)
    — Red Hat OpenShift AI's `odh-model-controller`
    sent its Service Account bearer token to a URL
    a namespace `edit` user controlled, escalating
    to cluster-admin (CVE-2026-11599, CRITICAL 9.9;
    RHSA-2026:121471, fixed in 2.25.15). Whoever
    chooses the destination receives the credential.

136. [One Hundred Thirty-Six Token Thefts, One Missing Control](fastify-jwt-verify-callback-forgery-dpop-analysis.md)
    — @fastify/jwt's callback verify answered
    success before verification completed when the
    key was a function: forged, unsigned and expired
    tokens all passed (GHSA-c76c-2mq5-6g7m /
    CVE-2026-157213, HIGH 8.1; fixed in 10.2.10).
    The verdict was read from an empty envelope.

137. [One Hundred Thirty-Seven Token Thefts, One Missing Control](perforce-has-sample-saml-key-forgery-dpop-analysis.md)
    — Perforce Helix Authentication Service signed
    SAML assertions with the publicly available
    sample private key by default, so anyone could
    forge identity for every relying application
    (CVE-2026-149110, CRITICAL 9.3; 2026.2
    unaffected). The trust anchor itself was public.

138. [One Hundred Thirty-Eight Token Thefts, One Missing Control](busybox-httpd-proxy-header-credential-interception-dpop-analysis.md)
    — BusyBox httpd turned a `Proxy:` request header
    into `HTTP_PROXY` for CGI scripts, routing
    credentialed outbound requests through an
    attacker's proxy (CVE-2026-157324, HIGH 8.3
    CVSS 4.0; no fixed release named yet). Httpoxy,
    a decade on.

139. [One Hundred Thirty-Nine Token Thefts, One Missing Control](posit-workbench-session-rpc-secret-dpop-analysis.md)
    — Posit Workbench placed its server-wide session
    RPC secret in every user's process, and the
    secret authorized calls as any other user
    (CVE-2026-152292, HIGH 8.7; fixed in 2026.12,
    rotation required). One shared string, every
    identity.

140. [One Hundred Forty Token Thefts, One Missing Control](dlt-pagination-bearer-leak-dpop-analysis.md)
    — dlt's REST paginator followed unvalidated
    `next` URLs and re-applied bearer/API-key/basic
    credentials to whatever host they named
    (CVE-2026-158900, HIGH 8.2; no fixed version
    named). Pagination is where clients stop
    reviewing where credentials go.

141. [One Hundred Forty-One Token Thefts, One Missing Control](lemonldap-token-type-confusion-dpop-analysis.md)
    — LemonLDAP::NG accepted authorization codes
    and refresh tokens as access tokens, plus a
    PKCE parameter bypass, predictable one-time
    tokens, and second-factor token replay
    (CVE-2026-156979 and batch; fixed in
    2.16.11/2.21.7/2.24.0). The string existed, so
    it was believed.

142. [One Hundred Forty-Two Token Thefts, One Missing Control](contextforge-unsigned-identity-claims-dpop-analysis.md)
    — IBM ContextForge MCP Gateway signed only the
    user ID and email in propagated identity
    claims, leaving roles and admin flags unsigned
    and replayable indefinitely (CVE-2026-130570,
    HIGH 7.4; fixed in 1.1.2). A bearer token
    calling itself a header.

143. [One Hundred Forty-Three Token Thefts, One Missing Control](openwebui-verify-connection-session-token-dpop-analysis.md)
    — Open WebUI's Verify Connection sent the
    user's session token to the configured tool
    server even with "No authentication" selected
    (CVE-2026-154674, MEDIUM 6.8; fixed in 0.12.4).
    The third mechanism, the same payload.

144. [One Hundred Forty-Four Token Thefts, One Missing Control](platypush-plaintext-session-token-replay-dpop-analysis.md)
    — Platypush path traversal read `main.db`,
    whose plaintext long-lived session tokens
    replayed straight to `shell.exec`
    (CVE-2026-159153, CRITICAL 9.8 NVD / HIGH 8.1
    advisory; fixed in 1.4.2). What you store
    should not be what you accept.

145. [One Hundred Forty-Five Token Thefts, One Missing Control](forgejo-pull-request-target-secrets-dpop-analysis.md)
    — Forgejo let a pull request name an unintended
    reference as its base branch, running attacker
    workflows under `pull_request_target` with
    repository secrets, exploited in the wild
    (CVE-2026-159194, CRITICAL 9.9; fixed in
    15.0.15/17.0.5). The trigger string was the
    credential.

146. [One Hundred Forty-Six Token Thefts, One Missing Control](argocd-credential-identity-batch-dpop-analysis.md)
    — Argo CD batch: forged Bitbucket webhooks
    harvested stored repository credentials,
    plaintext Dex/OIDC secrets sat world-readable,
    client identity headers were forwarded as
    assertions, and cluster credentials rode in
    ApplicationSet annotations (CVE-2026-159574,
    CVE-2026-159575, CVE-2026-159571,
    CVE-2026-159579). Strings believed because of
    where they sat.

147. [One Hundred Forty-Seven Token Thefts, One Missing Control](quarkus-mcp-notification-session-hijack-dpop-analysis.md)
    — Quarkus MCP extension notification streams
    used predictable sequential identifiers with no
    ownership validation, so an authenticated user
    could intercept or terminate another's stream
    (CVE-2026-157950, HIGH 8.8). A session ID
    treated as a capability.

148. [One Hundred Forty-Eight Token Thefts, One Missing Control](netskope-jwt-claims-certificate-dpop-analysis.md)
    — Netskope Private Access enrollment did not
    validate JWT claims against the requested
    user, letting one user's token obtain another's
    certificates and tunnels (CVE-2026-155451,
    HIGH 8.3; fixed in R143). A bearer string
    laundered into a durable identity.

149. [One Hundred Forty-Nine Token Thefts, One Missing Control](aimeos-stolen-token-password-reset-dpop-analysis.md)
    — Aimeos password change/reset left sessions
    and Sanctum tokens alive, including indefinite
    admin access to its MCP server
    (CVE-2026-159156, HIGH 7.6; fixed in
    2026.10.4). The recovery ceremony changed
    nothing the attacker held.

150. [One Hundred Fifty Token Thefts, One Missing Control](mcp-git-credential-error-leak-dpop-analysis.md)
    — the official git MCP server returned raw git
    error strings to the tool caller, leaking
    credentials embedded in remote URLs into client
    and model context (GHSA-wmqp-mjqx-wrvr, HIGH;
    patched in 2026.12.25). The error message is a
    credential channel.

151. [One Hundred Fifty-One Token Thefts, One Missing Control](huginn-session-oauth-token-dpop-analysis.md)
    — Huginn recorded Cookie/Authorization headers
    into webhook event payloads, capturing admin
    session cookies, and let users pre-claim
    nonexistent Service IDs to inherit a victim's
    OAuth token later (CVE-2026-159645,
    CVE-2026-159647; fixed in 2026.12.25). One flaw
    steals the string, the other pre-positions a
    claim on it.

152. [One Hundred Fifty-Two Token Thefts, One Missing Control](vestel-cognito-home-takeover-dpop-analysis.md)
    — Vestel Smart Life trusted a client-writable
    Cognito attribute as the user-to-home binding,
    letting an attacker take over another
    customer's home and obtain authorization codes
    for third-party integrations (CVE-2026-143802,
    CRITICAL 9.3). Legitimate tokens, issued to the
    wrong principal.

153. [One Hundred Fifty-Three Token Thefts, One Missing Control](swing-music-pairing-code-token-dpop-analysis.md)
    — Swing Music's permissive CORS and missing
    CSRF protection let a same-site origin fetch a
    pairing code from a signed-in browser and
    redeem it for the user's tokens
    (CVE-2026-159641, HIGH 7.6; fixed in 3.1.0).
    The issuance ceremony, split across two trust
    contexts.

154. [One Hundred Fifty-Four Token Thefts, One Missing Control](aviwest-streamhub-forged-jwt-dpop-analysis.md)
    — Aviwest Streamhub shipped a hardcoded value
    usable to forge admin JWTs (CVE-2026-150062,
    CRITICAL 9.8). No theft needed when the minting
    secret ships with the product.

155. [One Hundred Fifty-Five Token Thefts, One Missing Control](pagescms-installation-token-dpop-analysis.md)
    — Pages CMS spent its GitHub App installation
    token after checking only that a caller had a
    linked GitHub username, letting collaborators
    widen their own permissions and dispatch
    arbitrary workflows (CVE-2026-159691,
    CVE-2026-159689; fixed in 3.0.0). A powerful
    bearer string, spent on a name.

156. [One Hundred Fifty-Six Token Thefts, One Missing Control](authentik-federated-jwt-username-dpop-analysis.md)
    — authentik matched federated JWTs to local
    users by username only, so a federated OIDC
    source issuing a chosen username minted tokens
    as that user (CVE-2026-160087, CRITICAL 9.4;
    fixed in 2026.5.9 and 2026.8.7). Identity
    binding on a name, not on (iss, sub).

157. [One Hundred Fifty-Seven Token Thefts, One Missing Control](bravura-token-revocation-host-header-dpop-analysis.md)
    — Bravura Security Fabric built its
    token-revocation URL from the Host header and
    sent the access token to an attacker-chosen
    host, while signed-out sessions kept answering
    as bearer tokens (CVE-2026-145749,
    CVE-2026-145748). Revocation as misdelivery.

158. [One Hundred Fifty-Eight Token Thefts, One Missing Control](opensign-otp-forge-session-token-dpop-analysis.md)
    — OpenSign let unauthenticated callers write
    their own email login codes into the OTP store
    and redeem them for any account's session token
    (CVE-2026-160093, CRITICAL 9.3). The proof of
    ownership, planted by the attacker.

159. [One Hundred Fifty-Nine Token Thefts, One Missing Control](airflow-kafka-keycloak-token-binding-dpop-analysis.md)
    — Apache Airflow's Kafka provider sent the
    `google_cloud_default` OAuth token to any broker
    whose name contained `managedkafka` and
    `cloud.goog`, while its Keycloak provider
    honoured a refresh-token cookie without checking
    it belonged to the session (CVE-2026-146890,
    CVE-2026-137658; both Apache-moderate, fixed in
    kafka 3.2.0 / keycloak 0.14.0). Recipient binding
    missing on the way out, presenter binding missing
    on the way in.


160. [One Hundred Sixty Token Thefts, One Missing Control](arangodb-jwt-alg-confusion-dpop-analysis.md)
    — ArangoDB's ES256 JWT folder mode trusted the
    token's `alg` header and used the EC public-key
    PEM as an HS256 HMAC secret, so anyone could
    forge a superuser token (CVE-2026-161269,
    CRITICAL 9.8; fixed in 3.12.11). The public key
    was the signing key.

161. [One Hundred Sixty-One Token Thefts, One Missing Control](xwiki-oidc-unsigned-id-token-dpop-analysis.md)
    — XWiki's OIDC authenticator accepted ID tokens
    without verifying the signature, so an
    unauthenticated attacker could log in as any
    user, including administrators
    (CVE-2026-160938, CRITICAL 9.3; patched in
    2.26.0, 2.25.3 only partial). The identity was
    whatever the string said.

162. [One Hundred Sixty-Two Token Thefts, One Missing Control](geode-github-token-audience-dpop-analysis.md)
    — Geode Server exchanged any GitHub token for a
    Geode account: a no-scope token issued to an
    attacker's OAuth app, or a repository-scoped
    installation/`GITHUB_TOKEN` treated as the
    owner's identity (CVE-2026-160690,
    CVE-2026-160691; CRITICAL, fixed in 0.61.2).
    Audience and purpose, unchecked.

163. [One Hundred Sixty-Three Token Thefts, One Missing Control](inventree-api-token-oracle-dpop-analysis.md)
    — InvenTree's generic metadata endpoint ran
    caller-chosen field lookups before
    authorization, an oracle that exposed other
    users' raw API tokens for replay
    (CVE-2026-161174, HIGH 8.6; fixed in 1.5.3 and
    1.6.0). The recovered string was the identity.

164. [One Hundred Sixty-Four Token Thefts, One Missing Control](pgwire-oidc-audience-claims-dpop-analysis.md)
    — pgwire's OIDC validator accepted tokens
    issued for other clients of the same issuer and
    matched database users on mutable
    `preferred_username`/unverified email instead
    of `sub` (CVE-2026-160835, CVE-2026-160836;
    HIGH). Replay on one path, name-wearing on the
    other.

165. [One Hundred Sixty-Five Token Thefts, One Missing Control](xwiki-oidc-token-user-binding-dpop-analysis.md)
    — XWiki's OIDC extension did not bind an access
    token to the user it was created for; any
    account that could create a token could
    authenticate as superadmin (CVE-2026-161494,
    HIGH 7.7; patched in 2.26.0). Genuine string,
    wrong principal — a second failure beside #161.

166. [One Hundred Sixty-Six Token Thefts, One Missing Control](tunarr-media-source-token-rebinding-dpop-analysis.md)
    — Tunarr let an unauthenticated caller rebind a
    Plex/Jellyfin/Emby source URI while keeping the
    stored access token, delivering it to the
    attacker's server (CVE-2026-161355, CRITICAL
    9.2; fixed in 2026.12.1). The credential stayed
    put, the destination moved.

167. [One Hundred Sixty-Seven Token Thefts, One Missing Control](2fauth-pat-refresh-purpose-confusion-dpop-analysis.md)
    — 2FAuth's refresh route exchanged a refused
    personal access token for an unchecked session
    cookie, bypassing SSO-only lockout into the
    owner's 2FA secrets (CVE-2026-161360, HIGH 8.6;
    fixed in 9.0.2). Purpose, unenforced at the
    exchange door.

168. [One Hundred Sixty-Eight Token Thefts, One Missing Control](cloudpods-mcp-agent-gateway-key-misdelivery-dpop-analysis.md)
    — Cloudpods' MCP agent feature never verified
    gateway-key ownership, so a project user could
    bind another tenant's AI gateway key and have
    the platform send it in plaintext to their own
    server (CVE-2026-162302, MEDIUM 6.0). Referenced
    by ID, resolved by privilege, delivered to
    whoever asks.

169. [One Hundred Sixty-Nine Token Thefts, One Missing Control](mission-control-agent-key-gateway-token-dpop-analysis.md)
    — Mission Control mapped operator-scoped agent
    keys to the global operator role, letting a
    scoped key read out the real gateway bearer
    token (CVE-2026-162428, HIGH 8.5; fixed in
    3.0.0). A scoped key that can fetch the
    unscoped credential is not scoped.

170. [One Hundred Seventy Token Thefts, One Missing Control](glinet-glkvm-session-cookie-theft-dpop-analysis.md)
    — GL.iNet glkvm-cloud's session cookie lacked
    HttpOnly, so script through its own device-web
    proxy could harvest an administrator's session
    ID for replay (CVE-2026-162443, HIGH 8.6; fixed
    in 3.3.0). The proxy made every device page a
    credential harvester.

171. [One Hundred Seventy-One Token Thefts, One Missing Control](mouse-mcp-cleartext-access-token-dpop-analysis.md)
    — mouse-mcp sent a two-hour access token and
    live microphone audio over an unencrypted
    WebSocket (CVE-2026-162661, HIGH 8.3; fixed in
    v0.1.2). Cleartext transport, generous capture
    window.

172. [One Hundred Seventy-Two Token Thefts, One Missing Control](weaviate-google-credential-misdelivery-dpop-analysis.md)
    — Weaviate never validated the Google modules'
    `apiEndpoint`, so a schema-write or query-only
    user could have the server send the operator's
    Google API key or cloud-platform-scoped OAuth2
    access token to an attacker host
    (CVE-2026-162908, HIGH 8.5; fixed in 1.39.3).
    The destination field was the vulnerability.

173. [One Hundred Seventy-Three Token Thefts, One Missing Control](mcp-registry-namespace-pat-binding-dpop-analysis.md)
    — The official MCP Registry bound namespaces
    to reusable GitHub login names instead of
    numeric account IDs (CVE-2026-163682, MEDIUM
    6.1; fixed in 1.8.44 plus operator backfill),
    and mcp-publisher forwarded a supplied GitHub
    PAT to custom registries and across redirects,
    where it could be replayed elsewhere
    (GHSA-wf9q-5m7r-8266, medium; fixed in
    1.8.58). Bound to a string, bound to no
    audience.

174. [One Hundred Seventy-Four Token Thefts, One Missing Control](ansible-galaxy-oauth-token-exposure-dpop-analysis.md)
    — Ansible Galaxy's import worker executed
    uploaded collection code (CVE-2026-146619),
    and the import logs exposed 62 users' GitHub
    OAuth tokens and 31 Galaxy API tokens, 12 of
    them administrators', for 19 days. Stored
    bearer strings, published by the registry's
    own log page; every token had to be
    invalidated because none was bound to a
    presenter.

175. [One Hundred Seventy-Five Token Thefts, One Missing Control](projectdiscovery-ci-pat-replay-dpop-analysis.md)
    — A crafted filename in a
    `pull_request_target` workflow leaked
    ProjectDiscovery's classic `pdteamx` PAT into
    a public CI log; replayed within minutes, it
    pushed probe templates that the pipeline
    auto-signed into release v10.5.6, and the
    signing key itself was printed to a log.
    ProjectDiscovery attributes it to its own
    red-team agents; the exposure was public
    either way.

176. [One Hundred Seventy-Six Token Thefts, One Missing Control](foxit-entra-client-secret-replay-dpop-analysis.md)
    — A cross-tenant flaw in Foxit Admin Console
    exposed customers' Entra ID client secrets;
    after the hotfix, one IP signed in with them
    across 100 tenants, 591 sign-ins in 16
    minutes. The hotfix closed the hole and
    revoked nothing: a pasteable secret redeems
    anywhere until each customer deletes it.

177. [One Hundred Seventy-Seven Token Thefts, One Missing Control](php-http-cookie-domain-misdelivery-dpop-analysis.md)
    — php-http/message matched cookie domains
    with a word boundary where RFC 6265 requires
    a dot, so `example.com` cookies also went to
    `attacker-example.com` (CVE-2026-163755, HIGH
    8.2). One character class between a session
    cookie and the wrong host.

178. [One Hundred Seventy-Eight Token Thefts, One Missing Control](needle-credential-reuse-misdelivery-dpop-analysis.md)
    — Needle wrote URL credentials into the
    caller's reusable options object, so a later
    request to another host carried the earlier
    host's Basic credentials, and its digest mode
    answered Basic challenges with the raw
    password (CVE-2026-163746, HIGH 8.2). The
    recipient binding lived nowhere durable.

Written in the "雪中送炭" spirit: expert analysis first, product second. This
series is the identity-domain evidence surface of
[01010101.ai](https://01010101.ai): each entry is checked against primary
sources and states exactly where sender-constrained tokens would and would not
have changed the outcome. This repository remains the technical archive and
long-tail retrieval surface for the series.

---

*Published by [01010101.ai](https://01010101.ai).*
