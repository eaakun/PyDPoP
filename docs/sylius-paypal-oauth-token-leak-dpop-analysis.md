# Eighty-Five Token Thefts, One Missing Control

> **[01010101.ai](https://01010101.ai)** · Identity-domain evidence series — real token-theft incidents, verified against primary sources.

## The incident

The Sylius PayPal Plugin — the Sylius Core Team's official
plugin for the PayPal Commerce Platform — let anyone on the
internet hand it a URL, and it fetched that URL carrying
the merchant's live PayPal OAuth access token. No
authentication, no check that the request came from PayPal
(CVE-2026-97388, CRITICAL 10.0, published 2026-12-07).

The refund webhook endpoint, `POST /paypal-webhook/api/`
(route `sylius_paypal_webhook_refund_order`), did not
verify that requests actually originated from PayPal. It
read the refund resource URL straight from the request body
— `resource.links[rel="up"].href` — and, while fetching
that resource, attached the merchant's PayPal OAuth 2.0
access token as an `Authorization: Bearer` header to a
request sent to that URL. Because the URL came from the
unauthenticated request body, an attacker could point it at
a server they control and capture the token from the
incoming `Authorization` header.

With the leaked token, an attacker can call the PayPal REST
API on the merchant's behalf — inspect transactions, issue
or manipulate refunds — for as long as the token is valid.
And the same unverified request drives a second, financial
harm. After fetching the resource, the endpoint read the
PayPal order id from the returned body and used it to look
up a matching local payment, then applied the refund
transition to that payment. Because the response came from
the attacker-controlled URL, the order id was
attacker-supplied too: returning a PayPal order id that
matches an existing payment marks that payment as refunded,
and applying that transition makes the plugin issue a real
refund through PayPal's API using the merchant's own
credentials — returning the captured funds to the payer and
causing a direct financial loss to the merchant.

Anyone running the plugin with the PayPal refund webhook in
use is affected. Fixed in 1.7.9 and 2.0.11; the advisory
also documents a workaround (a decorating API class that
refuses to attach the token to any host other than PayPal's
API hosts) for shops that cannot update immediately.

Sources: NVD CVE-2026-97388
(https://nvd.nist.gov/vuln/detail/CVE-2026-97388); GitHub
Security Advisory GHSA-68x5-h4fj-7x4j
(https://github.com/Sylius/PayPalPlugin/security/advisories/GHSA-68x5-h4fj-7x4j).

## Why it's DPoP-shaped

The misdelivery family, seventeenth outing — after Camel
#13, ORAS and axios #76, Kiali #71, Superagent #72, and
hex #83. The shape is always the same: a server that
attaches a bearer token to a request whose destination the
attacker chooses. A sender-constrained token changes that
deal: the string is not sufficient without the holder's
private key, so a token captured by an attacker's server
fails presentation on PayPal's API. The honest boundary,
as ever: DPoP does not fix the webhook. Verifying that the
request came from PayPal — and refusing to fetch
attacker-supplied URLs with the merchant's token — is the
fix, and it is what 1.7.9 and 2.0.11 do. What DPoP changes
is whether the misdelivered string is worth anything
afterwards.

What this one adds to the family is that the token is not
the only thing stolen — it is the instrument of a second
theft. The endpoint does not merely leak the merchant's
PayPal token; it then acts on the attacker's response as
though it were PayPal's, and issues a real refund with the
merchant's own credentials. The token leak and the
financial loss are the same request. Earlier misdelivery
entries ended with the attacker holding a string; this one
ends with the merchant's money moving. That is also why the
DPoP angle matters here in a way it does not in a pure
SSRF: the attacker's server receives a live OAuth access
token that is immediately replayable against PayPal's API,
and the refund it triggers is executed by the merchant's
own plugin, with the merchant's own token, against PayPal.
Binding the token to the plugin's key would leave the
attacker holding a string PayPal will not accept from
them — and the refund path would have nothing to spend.

This entry is deliberately distinguished from the
SSRF-disclosure class the series filters (Grafana Azure
#88967, n8n Slack #118679, CKAN #76812): in those, a token
is disclosed as a side effect of a server-side request
forgery, and the token is a static service credential. Here
the endpoint by design fetches a caller-supplied URL while
attaching the merchant's live OAuth access token — direct
misdelivery of a bearer token, the same class as Kiali #71
and hex #83 — and the stolen artifact is replayed against
PayPal's API as a bearer token. That is the token class,
and it is why this one is published and those are not.

The proof-key-hands test passes cleanly here: the attacker
receives the bearer string and nothing else. A DPoP-bound
PayPal token would arrive at the attacker's server as a
string the attacker cannot present, because the proof key
never leaves the merchant's server. The forced refund is
the honest boundary's edge — DPoP binds the token, not the
webhook's state machine — but the refund is executed
through PayPal's API with the merchant's token, and a
token the attacker cannot present cannot fund it.

## Notes / honesty checks

- Gating, stated plainly: the attack requires a shop
  running the Sylius PayPal Plugin with the refund webhook
  endpoint reachable — no authentication, no victim
  interaction, no account. The attacker supplies the URL
  and reads the token from their own server's logs.
- DPoP does not fix the webhook, and PayPal does not issue
  DPoP-bound tokens today — the angle is the token class,
  not a claim about PayPal's roadmap. The fix is 1.7.9 or
  2.0.11, or the advisory's host-validating decorator as a
  workaround. The DPoP angle is the second line of
  defence: had the merchant's PayPal token been
  sender-bound, the captured string would have been
  unredeemable without the plugin's proof key.
- The PayPal token is a genuine OAuth 2.0 access token —
  the merchant's live credential to PayPal's REST API — so
  this entry needs no session-credential caveat. What it
  does need is the scope caveat: the token is short-lived,
  and the attacker must use it while it remains valid. The
  refund, by contrast, is executed by the merchant's own
  plugin in the same request, so it does not wait on the
  token's lifetime.
- Sylius is a PHP project, not a Python one, and this is
  analysis, not a pitch: pydpop is a Python library and
  has no role in fixing the PayPal plugin. Updating to
  1.7.9 or 2.0.11 is the fix. What carries over is the
  control shape — a token bound to its holder's key
  survives the endpoint that hands it to a stranger — and
  that is the only claim this piece makes about DPoP.
- No new issue or report was filed against the Sylius
  PayPal Plugin for this piece: the advisory and the CVE
  are published, and the fix is shipped. This analysis
  does not disturb anyone.

---

*Published by [01010101.ai](https://01010101.ai) as part of its identity-domain evidence series. Series index: [token-thefts-series-index.md](token-thefts-series-index.md).*
