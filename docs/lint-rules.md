| SET091 | error | HTTPRoute rule `retry` block is invalid and the gateway refuses it: `codes` outside 400-599, `attempts` outside 0-10, `backoff` not a duration, `perTryTimeout` not a positive duration, `jitter` outside 0-1 |
| SET092 | warning | HTTPRoute rule `retry` block has `attempts: 0`, so it never retries |
# Lint rules

`setura lint --rules` prints the table. IDs are stable. Errors fail `lint`
(exit 1); warnings fail only with `--strict`.

| ID | Severity | Meaning |
|----|----------|---------|
| SET001 | error | HTTPRoute has no parentRefs |
| SET002 | error | every backendRef in a rule has weight 0 |
| SET003 | warning | rule has no backendRefs and no redirect |
| SET004 | warning / error | cross-namespace backendRef needs a ReferenceGrant (see below) |
| SET005 | error | parentRef sectionName names an undeclared listener |
| SET006 | warning | HTTPRoute hostnames do not intersect the listener |
| SET007 | error | HTTPS/TLS listener without tls block |
| SET008 | error | duplicate listener name or port/protocol/hostname |
| SET009 | warning | two routes shadow each other |
| SET010 | error | GRPCRoute has no parentRefs or no rules |
| SET011 | warning | GRPCRoute/TLSRoute hostnames do not intersect the listener |
| SET012 | warning | ReferenceGrant with empty `from` or `to` |
| SET013 | error | listener `allowedRoutes` (namespaces or kinds) rejects the route |
| SET014 | error | negative or overflowing weights, or mixed Service/non-Service backendRefs in one rule |
| SET015 | error | shadow-diff block or `setura.zyvor.dev/shadow-diff` annotation is invalid, or names a rule without a `RequestMirror` (see [shadow.md](shadow.md)) |

| SET016 | warning | `setura.zyvor.dev/auth` JWT policy has no `audience`, or fetches its JWKS over plain http (see [security.md](security.md)) |
| SET017 | warning | `setura.zyvor.dev/auth` API key or basic auth password stored in clear text instead of a hash |
| SET018 | error | `setura.zyvor.dev/auth` block or annotation is invalid, or names a rule that does not exist |
| SET023 | error | a key under `setura.zyvor.dev/` on a rule, route, Gateway, listener, `tls.options` or an annotation is not a known Setura extension (see below) |
| SET030 | error | direct-response, rate-limit or limits block (rule extension or annotation) is invalid or targets no rule, a direct-response rule also names backends, a redirect, a mirror or ExternalAuth, or a listener has invalid TLS version or limits settings (see [direct-response.md](direct-response.md) and [limits.md](limits.md)) |
| SET031 | error | `setura.zyvor.dev/fault` block or annotation is invalid, has no `ttl` or `expires` (a fault must always end), or names a rule that does not exist (see [chaos.md](chaos.md)) |
| SET019 | error | Gateway API 1.5 setting the built-in gateway refuses: malformed CORS filter, ExternalAuth without protocol or backendRef, invalid session persistence, `backendRequest` longer than `request`, BackendTLSPolicy without hostname or CA source (see [gateway-api-1-5.md](gateway-api-1-5.md)) |
| SET020 | error | API plan file (`setura lint --plans FILE`) does not parse or validate: unknown field, undefined plan, negative quota, price without currency, bad route or method (see [metering-plans.md](metering-plans.md)) |
| SET021 | warning | API plan file names a route (plan `routes` or `unmeteredRoutes`) that no HTTPRoute in the snapshot has |
| SET022 | warning | API plan file maps `apikey:NAME` for a key that no route's apiKey policy declares |
| SET060 | warning | OIDC policy is weak: plain `http` issuer (outside loopback), `cookie.secure: false`, `sameSite: None`, or a public client without `clientSecret` (see [oidc.md](oidc.md)) |
| SET061 | warning | authorization rules cannot work as written: no rules, only allow rules under a default `allow`, or a rule that matches every request and hides the ones after it (see [authorization.md](authorization.md)) |
| SET062 | warning | OIDC policy authenticates by cookie but the rule has no `csrf` block |
| SET063 | error | header modifier uses `{claim:NAME}` on a rule without a `jwt` or `oidc` policy, so the claim is never available |
| SET064 | error | listener `tls.options` `setura.zyvor.dev/tls-cipher-suites` or `setura.zyvor.dev/tls-session-resumption` is invalid (unknown, insecure or TLS 1.3 suite, or not `on`/`off`) |
| SET065 | warning | auth policy injects a credential into the upstream request but nobody has to authenticate to use it |
| SET040 | error | `setura.zyvor.dev/ai` block or annotation is invalid, or names a rule that does not exist (see [ai-gateway.md](ai-gateway.md)) |
| SET041 | error | AI token budget counts per an identity (`apikey`, `subject`, `claim:NAME`) the rule's auth policy cannot provide |
| SET042 | warning | AI budget or cache identity is a request header the client sets itself, on a rule without an auth policy |
| SET043 | warning | AI provider with an API key is called over plain `http://` outside loopback, private addresses and in-cluster names |
| SET044 | warning | AI rule has no auth policy: everyone who can reach the gateway spends the provider keys |
| SET045 | warning | AI prompt cache scope `route` on a rule that authenticates: one client's cached answer can be served to another |
| SET046 | warning | AI `monthlyCost` budget with no `prices` on the route (only `--ai-prices` on the gateway could price it) |
| SET047 | warning | AI rule also has `backendRefs`, which are ignored |
| SET050 | error | `setura.zyvor.dev/load-balancer` block or annotation is invalid, or names a rule that does not exist (see [load-balancing.md](load-balancing.md)) |
| SET051 | warning | `consistentHash` on a rule that splits traffic across several `backendRefs`, or that also has `sessionPersistence`: the hash does not pin the client |
| SET052 | error | Backend declaration (snapshot `backends` entry or `setura.zyvor.dev/backends` annotation) is invalid: bad endpoint or unix socket path, weight, zone, priority, `dns` or `loadBalancer` block |
| SET053 | error | `backendRef` of kind `Backend` (group `setura.zyvor.dev`) names a backend that is not declared |
| SET080 | warning | Envoy Gateway policy sets fields Setura ignores (see [envoy-gateway-compat.md](envoy-gateway-compat.md)) |
| SET081 | warning | Envoy Gateway policy targets a Gateway or route that is not in the snapshot |
| SET082 | warning | two Envoy Gateway policies of one kind target the same object at the same level: the oldest wins, the others are Conflicted |
| SET083 | warning | Envoy Gateway SecurityPolicy has a field Setura cannot enforce (`basicAuth`, an `oidc` policy that cannot be translated, an authorization rule beyond methods): the controller refuses the targeted traffic (see [envoy-compat.md](envoy-compat.md)) |
| SET070 | error | `setura.zyvor.dev/compress`, `grpc-web` or `bandwidth` block or annotation is invalid (brotli/zstd, bad size or rate, unknown field) or names no rule (see [traffic-shaping.md](traffic-shaping.md)) |
| SET071 | warning | shared rate limit fails closed (`failOpen: false`) or has `fallback: none`: a Redis outage refuses all traffic or lifts the limit (see [shared-rate-limits.md](shared-rate-limits.md)) |
| SET072 | warning | shared rate limit counts per a request header the client sets, on a rule without an auth policy |
| SET073 | warning | compress block lists a content type that is already compressed |
| SET074 | warning | gRPC-web rule has neither `allowOrigins` nor a CORS filter |
| SET075 | warning | gRPC-web rule also has retries or a mirror, which do not apply to bridged calls |
| SET076 | warning | listener `maxConnectionsPerIP` is above `maxConnections` |
| SET090 | error | HTTPRoute rule filters the Gateway API rejects: `URLRewrite` with `RequestRedirect`; a repeated `RequestHeaderModifier`, `ResponseHeaderModifier`, `URLRewrite` or `RequestRedirect`; a filter without its block (or with another filter's block); `ReplacePrefixMatch` where a match is `Exact` or a regular expression; a path modifier whose `type` and field disagree; a redirect `scheme` other than `http` or `https`; a redirect `port` outside 1 to 65535 (see Filter combinations below) |

## ReferenceGrants (SET004, SET012)

`setura snapshot` now also reads `referencegrants.gateway.networking.k8s.io`
in the snapshot namespace and in every namespace a backendRef points to, plus
`grpcroutes` and `tlsroutes`. All of these are best effort (the CRDs are
optional). When all ReferenceGrant reads succeed the snapshot gets
`"captured": ["referencegrants", ...]`; grants are stored as resources keyed
`referencegrants.gateway.networking.k8s.io/NAMESPACE/NAME`.

- Snapshot has `captured` containing `referencegrants`: SET004 is an **error**
  unless a grant in the target namespace has a `from` entry for the route's
  group/kind/namespace and a `to` entry for the backend group/kind (and name,
  when set). Matching backendRefs produce no finding.
- Otherwise (old snapshots, or grants not readable): SET004 stays a **warning**.

## allowedRoutes (SET013)

Listener `allowedRoutes.namespaces.from` of `Same` (explicit) rejects routes
from another namespace; `All` and `Selector` are accepted (selectors are not
evaluated). A non-empty `allowedRoutes.kinds` must include the route kind.
A parentRef without `sectionName` only fails when every listener rejects it.
Gateways in other namespaces are judged only when `snapshot` captured them in
the optional top-level `foreign` object (keyed
`gateways.gateway.networking.k8s.io/NAMESPACE/NAME`); otherwise they are
skipped.

## Schema compatibility

The schema is still `setura.route-specs/v1`. `captured` and `foreign` are
optional; snapshots without them lint as before.

## Unknown extension keys (SET023)

Every key under `setura.zyvor.dev/` is a Setura extension. The gateway reads only the
keys it knows (`auth`, `direct-response`, `rate-limit`, `limits`, `compress`, `grpc-web`,
`bandwidth`, `fault`, `contract`, `ai`, `load-balancer`, `shadow-diff`, `backends`, the
Gateway annotation `client-allow` and the listener `tls.options` keys, plus the route wide or
`.rule-N` forms of the route annotations). A key it does not know is never read, so a
misspelling such as `setura.zyvor.dev/authh` or the annotation `setura.zyvor.dev/rate-limt.rule-1`
would run the route with no auth or no rate limit. `lint` reports SET023 (error) with the
nearest known key as a suggestion. The table the lint, the gateway and the dashboard use is
read from the gateway's own structs, so it cannot drift from what the code understands.

At run time the gateway fails closed:

* A snapshot rule (or a GRPCRoute rule) with an unknown `setura.zyvor.dev/` key is invalid,
  like a block that fails validation: the route is not served and its `Accepted` condition is
  `False` with reason `UnsupportedValue` and a message naming the key.
* A route annotation (snapshot or Kubernetes) within two edits of a known key (one edit for
  the short names `auth` and `ai`) is treated as a misspelling the same way: no rule of the
  route is served.
* Any other unknown route annotation is ignored, the route is served, `Accepted` stays `True`
  and its message ends with `WARNING: unknown Setura extension key ...`; Kubernetes mode also
  logs it. `setura why` prints the warning under the matching rule.

Unknown Gateway annotations, listener keys and `tls.options` keys are reported by lint only.
## Filter combinations (SET090)

SET090 reads only the declared `filters` of each HTTPRoute rule. The Gateway API says `URLRewrite` and `RequestRedirect` "may not be combined", that repeating a core filter has unspecified behaviour, and lets a controller report `IncompatibleFilters` when it refuses a combination. SET090 reports what a conforming controller would refuse so you find out before the route shows `Accepted: False`. The checks that the API reference page did not state in words (the one-per-rule limit as an admission rule, `ReplacePrefixMatch` needing a prefix match, the redirect scheme enum) follow the published CRD validation as the authors understand it and were not confirmed from an upstream page. Filters inside `backendRefs`, GRPCRoute filters and extension filters are not examined. The built-in gateway tolerates some of these combinations; SET090 is about portability to other controllers.
