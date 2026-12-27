# Changelog

## Unreleased

## 0.10.0

### Security: rotating a credential in place did not take effect (v0.7.0-rc1 to 0.9.1)

In a cluster (`--kubernetes`), replacing an API key or password hash under the same name did not reload the gateway: **the old credential kept working** and the new one was refused until something else changed or the gateway restarted. Affected releases: v0.7.0-rc1 to 0.9.1. Fixed in 0.10.0.

Workaround on the affected releases: give the key or user a new name when you rotate it, or restart the gateway after the change. If you rotated a credential in place on an affected release and the gateway has not restarted since, treat the old one as still accepted until you upgrade or restart.

### Not tested for this release

- The rotation fix is covered by tests against a fake Kubernetes API, not by rotating a credential on a real cluster.
- The Gateway API conformance suite was not run for this release.
- The dashboard changes were not viewed in a browser or checked against a real cluster.
- Upgrading an existing installation from 0.9.1, including a Helm upgrade, was not tried.

Read the two "Behaviour changes" and "Breaking-ish change" sections below before upgrading from 0.9.1.

### Changed

- The dashboard's "needs a token" page says where the token comes from and how to set a new one.

### Fixed

- **In a cluster, rotating a credential in place did not take effect.** The controller detected changes from a redacted copy of the configuration, so replacing only an API key or password hash (or clear-text value, or the query of `jwt.jwksUri`) under the same name did not reload: the old credential kept working and the new one was refused until something else changed or the gateway restarted.
- **The dashboard raised no finding for an auth annotation the gateway cannot use.** It now reports SET018.
- **`gateway run --ui` could show "All routes healthy" for a configuration `setura lint` rejects** (a misspelt or unusable `setura.zyvor.dev/` annotation, a `shadow-diff` key on the filter, with `--force`). The dashboard now lints the configuration as it was loaded, a config file or the cluster objects, instead of a re-encoding of what compiled. A lint error that belongs to no route (on a Gateway, say) also turns the status line to "Configuration has lint errors", and URL credentials are removed from finding messages.
- `setura watch --ui --ui-redact` left single-label hostnames such as `localhost` readable, and its live feed was not redacted at all.
- **WebSocket and other upgrades returned 502 on rules with `timeouts.backendRequest` or `retry.perTryTimeout`** (`101 switching protocols response with non-writable body`). The upgrade now goes through, and neither timeout cuts the upgraded stream. `timeouts.request` behaves as before.
- **The dashboard drawer's observed split mixed rules and routes together.** It used the counters of the whole backend, so a backend shared by several rules showed their total in each. Rules now have their own counts (`ruleBackends` in `/stats`).
- `setura doctor gateway` says `Nothing was checked` and exits 1 when every check was skipped, instead of `Gateway looks healthy` and exit 0.
- SIGHUP killed `gateway run` and `gateway up` unless the access log was a file. It is now ignored when there is no file to reopen.
- `setura ui --redact` and `watch --ui --redact`: placeholders keep their numbers from one refresh to the next.
- SET015 now reports a `setura.zyvor.dev/shadow-diff` key placed on the RequestMirror filter instead of inside `requestMirror`, where it was silently ignored. It is an error, so `gateway run` refuses such a configuration without `--force`.
- `setura why --rate-key` rejects unknown values even without `--rate-limit`.
- `setura licence show --format json` prints JSON when no key is configured.
- TCP and UDP listeners are logged as `tcp://` and `udp://`, not `http://`.
- `setura history` without a file prints its example once; the dashboard formats all counts the same way; SET020-022, SET030, SET031 and SET060-065 have a title, explanation and fix, and a finding's message is no longer shown twice.
- The demo file no longer sets a 5s backend `timeout`, which closed WebSocket connections; the docs now say that `timeout` covers upgraded connections, and that an ACME listener still needs a `tls` block.
- **The dashboard reported working routes with API key or basic auth as not served.** `gateway run --ui` linted its redacted copy of the configuration, so every `<redacted>` hash raised SET018 ("route needs attention") while the route worked and `setura lint` was clean. It now lints the real configuration; hashes are still never part of anything the dashboard serves.
- **The compose demo stack did not start.** `compose.yaml` binds the admin endpoint to `0.0.0.0` inside the container without a token, which the gateway refuses, so `scripts/deploy-remote.sh --container` ended with "gateway did not become ready". The script now generates an admin token next to the dashboard token (also into an existing `.env`), and its failure message shows the container log.
- **The `.rpm` packages could not be installed.** `rpm -i` refused them on Fedora and Rocky Linux 9 with `invalid signature tag Archivesize (1046)` (releases 0.9.0 and 0.9.1 included): the main header repeated the payload size that rpm takes from the signature header, and carried no payload digest, which rpm 6 requires. CI now installs the built package with real `rpm`.
- **Followers wrote status once at startup.** With `--leader-elect`, every replica patched Gateway API status before its elector had started. A replica now writes only while it holds the Lease.
- Flaky tests that turned CI red: the PII access-log check, the AI budget concurrency bound, two checks that assumed access records are stored in request order, and the gRPC split check.

### Fixed: found by a customer-view test pass

- **The Helm chart did not grant what the controller needs.** Its ClusterRole lacked `tcproutes`, `udproutes`, `listenersets` and `backendtlspolicies` (and their status), and `list`/`watch` on Secrets and ConfigMaps. After a Helm install those routes and policies were silently not served (the 0.9.1 chart has the same gap; `setura gateway install` was correct).
- **The pre-commit hook passed broken files.** `setura lint --snapshot a.json b.json` read only `a.json` and ignored the rest. `lint` now refuses extra arguments with exit 2, and the hook lints every changed file.
- `gateway run` and `gateway up` print the admin address once instead of twice.
- `setura gateway status -h` and `gateway install --check -h` exit 0.
- `make e2e` stops with an explanation under macOS's bash 3.2 or LibreSSL instead of reporting false failures.

### Fixed: quickstart from a clean host

- `install.sh --dry-run` without `--version` printed a `.../download/vlatest/...` URL; it now shows the real latest release (or a `LATEST` placeholder offline). The README quickstart downloads `install.sh` and the demo file first.

### Breaking-ish change: a Gateway address the host does not own stops serving

A Gateway with exactly one `IPAddress` in `spec.addresses` now binds all of its listeners (TCP, UDP and HTTP) to that address instead of `--bind`. Before, the address was only reported in `status.addresses` and the listeners kept `--bind`. So a Gateway whose single `IPAddress` is **not on the host or pod** (typically a LoadBalancer IP) now reports `Programmed=False` with reason `AddressNotAssigned` and **does not serve**. Check your Gateways before upgrading: `kubectl get gateway -A -o jsonpath='{range .items[*]}{.metadata.name}{" "}{.spec.addresses}{"\n"}{end}'`, and remove the entry unless the pod owns the address (for example with `--host-network`). Several `IPAddress` entries and `Hostname` entries are still reported only. A type other than `IPAddress` or `Hostname`, or an address that does not parse, gives `Accepted=False` `UnsupportedAddress`. One port on two Gateways with different addresses is a listener `Conflicted` with reason `AddressConflict`. Binding to a network device (`SO_BINDTODEVICE`, VRF) is not supported. Tests: `internal/gateway/bindaddr_test.go`. See [telecom](docs/telecom.md#addressing).

### Added

- **Live traffic on the dashboard's route map.** Requests animate from listener to backend, backends show requests per
  second and error share, a failing backend is called out, and any connection can be replayed on the map (`docs/ui.md`).
- **`--udp-max-sessions N` and UDP drop metrics.** The per-listener UDP session cap (default 65536, unchanged) is now tunable up to 1048576. New `setura_gateway_udp_sessions_dropped_total{reason="full|draining"}` counts refused new clients and `setura_gateway_udp_sessions_max` reports the cap. Negative `--udp-idle-timeout`, `--udp-drain-grace` and `--udp-max-sessions` are now startup errors instead of being silently ignored. See `docs/telecom.md#sizing`.
- **Telecom documentation and L4 IPv6 tests.** `docs/telecom.md` states what is supported, refused and untested (SCTP is refused, GTP, Diameter and SIP are opaque bytes, no DSCP marking), with a worked UDPRoute and TCPRoute example and sizing notes (65536 UDP sessions per listener, file descriptors, memory read from the code and not measured). TCP and UDP listeners on IPv6 and a dual-stack `::` TCP listener are covered by `internal/gateway/l4ipv6_test.go`.
- **`--udp-drain-grace DUR`.** Opt in (default 0): on shutdown, live UDP sessions keep relaying for up to `DUR` while new clients are refused. See `docs/restarts.md`.
- **CI requires the IPv6 tests to run.** `make test-ipv6` sets `SETURA_REQUIRE_IPV6=1`, so those tests fail instead of skipping on CI.
- **`BenchmarkUDPRelay`.** A UDP relay benchmark in `internal/gateway`. No result is published; see `docs/telecom.md`.
- **DSCP marking is documented as a design only.** Nothing sets `IP_TOS` or `IPV6_TCLASS`.
- **Gateway address binding** (see the change above) and the `AddressNotAssigned`, `AddressConflict` and `UnsupportedAddress` reasons.

- **Backends without endpoints are visible.** Metric `setura_gateway_backend_endpoints{backend}` and the alert `SeturaGatewayBackendNoEndpoints` (no ready endpoint for 5 minutes), in `gateway install --with-monitoring` and the chart, with a runbook section.
- **A shared session persistence key in a cluster.** `gateway install --session-key-secret NAME` (chart: `sessionKeySecret`) gives every replica the signing key from an existing Secret, so sessions survive rollouts and work on any replica. Without one, a route with session persistence now says so in its `Accepted` condition and in `setura why`, and a key under 32 bytes is logged.
- **Connect retries.** A request of a rule without a `retry` block that cannot even connect to an endpoint (nothing was sent) now moves to another endpoint of the backend, for HTTPRoute and GRPCRoute: `--connect-retries` (default 1, 0 to 5; `resilience.connectRetries`), metric `setura_gateway_connect_retries_total`. This removes most of the 502s of a backend rollout in the setup measured in `docs/resilience.md`; it does not make backend rollouts lossless.
- **Graceful shutdown and lossless rollouts.** On `SIGTERM` the gateway fails `/ready` at once, gives up the status Lease, keeps accepting and serving for `--shutdown-delay` (asking clients to reconnect with `Connection: close` or `GOAWAY`), then closes the listeners and gives open requests, upgraded and TCP connections `--shutdown-timeout` to finish. New admin path `/live`. `gateway install` and the Helm chart now surge one pod before removing one (`maxUnavailable: 0`), set `minReadySeconds`, `terminationGracePeriodSeconds`, faster readiness probes and a liveness probe on `/live`, and with two or more replicas print a `PodDisruptionBudget` and spread the pods over nodes. New install options `--shutdown-delay` and `--shutdown-timeout`. A hard kill still drops requests; see `docs/restarts.md`.
- **JSON, regex and header assertions.** `explain --json-path "$.a.b[0]=VALUE"` (values: exact, `*`, `!=`, `>`, `>=`, `<`, `<=`, `~regex`), `--body-matches REGEX`, and header values `~REGEX` and `!` (absent); the same as `json`, `body_matches` and `headers` keys in `check` and `watch` files.
- **`check --retries N --retry-interval D`** and per-case `retries` and `retry_interval_ms`: a failed case is probed again, and `attempts` is reported when it was.
- **`certs` list mode.** Several `HOST:PORT` arguments or `--file FILE` print one table sorted by soonest expiry, with `--json`.
- **`cors --expect-refused`** passes only when a browser would refuse the origin.
- See `docs/assertions.md`.
- **`split` for GRPCRoute and TLSRoute.** `split --grpc` (`--grpc-method`) sends unary gRPC calls over h2c or TLS and reads the identity from response metadata; `split tls://HOST:PORT` samples one handshake per connection and names the backend by its certificate (`--identity cert-cn|cert-san|cert-sha256`, `--sni`). See `docs/probe-requests.md`.
- **`certs --domain-expiry`.** Registration expiry over RDAP in the certificate table (`--warn-domain-days`, `--rdap-url`, `--rdap-bootstrap`). Opt-in, because it sends the domain name to its registry; an unreadable date fails the run.
- **Variables in check and watch files.** `{{name}}` from `--var`, `--vars-file` or `SETURA_VAR_name`; an undefined name stops the run (and a rollout) before anything is sent or changed. A check file that contains literal `{{name}}` text now needs a leading backslash.
- **`bench --threshold`.** Pass conditions such as `p95<200`, `error_rate<0.01`, `rps>=50`.
- **`watch --alert-after` and `--alert-recover-after`.** Alert only after N consecutive failed or passed probes.
- **`setura echo` speaks gRPC.** It also accepts cleartext HTTP/2 and answers any unary call with status OK and its identity.

### Behaviour changes

- **Path normalisation is on by default.** `--normalize-path`, `--merge-slashes` and `--reject-escaped-slashes` now default to on, as in Envoy Gateway; `=false` restores the old behaviour. A path that climbs above the root (`/../x`) or contains `%00` is answered 400. `setura why` models the same defaults. See `docs/limits.md`.
- `setura lint --snapshot` (and every command that reads a snapshot) refuses an unknown top-level field instead of ignoring it.
- A failed connection to one of several endpoints is retried on another by default (it used to be a 502). `--connect-retries 0` restores the old behaviour.
- A gateway in `--kubernetes` mode now takes about 5 seconds (the delay) to exit after `SIGTERM`, 10 with the new manifests. Open requests get 20 seconds instead of 5 in every mode. A second signal exits at once. Apply the new manifests together with the new image: older images do not know the new flags.

### Fixed

- **Hostile paths reached backends unnormalised.** `GET /checkout/../admin` matched the `/checkout` route and the backend received `/checkout/../admin`; `/api/../../etc/passwd` through a prefix rewrite arrived as `/../../etc/passwd`. Paths are now normalised before route matching and rewriting (see Behaviour changes).
- **A listener that could not bind was silent.** With port 8080 held by another process `gateway up` printed `listening on ` with no port, logged no error and kept running with exit 0. A file-driven gateway now exits non-zero with `cannot listen on ADDR: ...: address already in use`.
- **Garbage and TLS handshakes on a plain HTTP port got no answer** until the header timeout (Go waits for 14 bytes for the h2c preface and a full request line). They get `400` at once.
- **`setura licence --help`** exits 0 and prints the usage on stdout like every other command.
- **`setura lint --write-baseline`** says `wrote baseline FILE (N findings recorded)` instead of reporting "No findings".
- **The dashboard on a cluster showed no backend or route counts, and no lines from entry points to routes.** Objects
  arrive as `namespace/name` there, and the lookups now read the namespace from that.
- **Web UI accessibility (axe).** Status chips now meet 4.5:1 contrast in light mode (`--ok` #166b2e, `--warn` #8f5200), and the accessible names of the "Jump to" button and of route cards contain their visible text.
- **A Service without ready endpoints answers 503, not 500, and its reference resolves.** A backendRef to a Service whose pods are none or all unready was reported as `ResolvedRefs=False` with reason `BackendNotFound`. It is now `ResolvedRefs=True`, and its share of the requests gets 503 (gRPC: `UNAVAILABLE`; TCP and TLS: the connection is closed; UDP: datagrams are dropped), as the Gateway API recommends. A missing Service or port, an unknown kind and a missing ReferenceGrant are unchanged: `ResolvedRefs=False` and 500. `setura why` shows the backend as `no-endpoints`, and `replay` and `pr-check` predict the 503. An empty `endpoints` list in a snapshot file is still a lint error (`SET052`), and a Setura `Backend` without endpoints is still refused. An `ExternalAuth` service without ready endpoints denies the request with 403, like any authorization service that cannot be reached (it answered 500).
- **A certificate rotation caught half way no longer closes the listener.** In file mode a poll between the write of the certificate and of the key found no usable pair and stopped serving the port until the next poll. A pair that was being served and changed moments ago is now waited for (the reload is reported as failed and the old certificate keeps serving); files that still do not match after 2 seconds are applied as before.
- **Flaky circuit breaker test.** It now waits for each state change, which the gateway records just after the client has the answer.
- **`make e2e` on Linux.** The compression check passed an empty suffix that GNU gzip refuses; the fake-Redis check failed on a busy host because its bash server missed the 250 ms deadline; the `nc` capture backend now waits until it is listening and reads only the capture made for the request, once its headers are complete.

### Dependency upgrades (checked 2026-11-25)

- `conformance/` test module: `k8s.io/api`, `apimachinery`, `client-go`, `apiextensions-apiserver` and `streaming` 0.37.1 to 0.37.2, `controller-runtime` 0.25.2 to 0.25.3, `google.golang.org/grpc` 1.84.0 to 1.85.0, `gateway-api-conformance-images` 0.2.0 to 0.3.0, `prometheus/client_golang` 1.24.0 to 1.25.0, `spf13/pflag` 1.0.10 to 1.1.0, the `golang.org/x` modules and other indirect modules. The module vets and compiles; the suite itself was not run (no cluster). `k8s.io/kube-openapi` stays at the revision `apimachinery` 0.37.2 requires: the newest one does not compile with it.
- `sigstore/cosign-installer` v4.1.3 to v4.1.4 (cosign 3.1.5) in the release and image workflows. Not run: they only run on a tag.
- No newer major exists for `gateway-api` (v1.7.0 is the latest) or for any pinned GitHub Action. The main module still has no third-party dependencies, and Go 1.27.4 is current.
- Still held back, for lack of a cluster to test them: Envoy Gateway v1.8.6 (v1.10.0 exists) and K3s v1.35.6 (v1.37.2 exists).

## 0.9.1

A patch release from the first end-to-end test of 0.9.0 (33 checks with real binaries and real traffic, now `make e2e`). It also carries the probe features merged from pull request #2, listed under Added below.

### Fixed

- **A misspelt Setura extension key can no longer leave a route unprotected.** In 0.9.0 a rule key such as `setura.zyvor.dev/authh` or an annotation such as `setura.zyvor.dev/rate-limt.rule-1` was ignored without a word, and the route was served with no auth or limit. Now `setura lint` reports every unknown `setura.zyvor.dev/*` key as error `SET023` with a suggestion; a rule with an unknown key is refused (`Accepted=False`, reason `UnsupportedValue`); a route annotation within two edits of a known key (one edit for the short names `auth` and `ai`) refuses the route too; any other unknown annotation is served with a warning in the route status and in `setura why`. If you rely on a key that is not in the table, lint now tells you.
- **Consistent-hash rings move only the keys they should.** Removing a backend used to reshuffle about 15% of the keys that were not on it, because the number of ring points per endpoint depended on the endpoint count. Points now depend only on the endpoint's weight, so removing one endpoint moves exactly its own keys. Maglev is documented as minimal, not zero, disruption.
- **`doctor gateway` and `why --admin` understand port maps.** `doctor gateway` no longer calls a foreign process "the running gateway" (it reads the gateway's real listeners from `/status`, and takes `--port-map` and `--port-offset`), and `why --admin` maps a real port through the gateway's port map.
- **Smaller fixes.** `WWW-Authenticate` and `X-RateLimit-*` are sent with their documented spelling on HTTP/1; the local fallback of a shared rate limit has a sane burst instead of 1; `why` prints rates as `2 tokens/min`; `docs/ai-gateway.md`, `docs/security.md` and `docs/shared-rate-limits.md` now match the behaviour.
- **`make e2e`** runs the 33-check end-to-end script against `bin/setura`. It is not part of `make test`. See `docs/verification.md`.

### Added

- **Request shaping for probes.** `explain`, `check` files and `watch` files can send a method (`GET`, `HEAD`, `OPTIONS`; `POST`, `PUT`, `PATCH`, `DELETE` need `--allow-unsafe-method` and carry no body) and request headers (`--request-header`, `request_headers`), over HTTP/1.1 and HTTP/2. This makes method-matched, header-matched and header-canary routes verifiable from the client. Host and framing headers, CR/LF and control characters, duplicates, and more than 32 headers or 16 KiB are refused.
- **`setura split`.** Sends requests and checks the share each backend identity answered with against expected weights, with a per-backend binomial tolerance (3.29 sigma, about 0.1% false alarms), a minimum sample size for small shares, unexpected-identity detection and an error budget. Honest about being statistical and client-side.
- **`setura cors`.** Sends the preflight a browser would send and judges the answer against the Fetch standard: status, `Access-Control-Allow-Origin`, credentials, methods, headers, `Max-Age`, and a `Vary: Origin` warning.
- **Lint rules `SET091` and `SET092`.** `SET091` reports an HTTPRoute rule `retry` block the gateway refuses (code outside 400-599, attempts outside 0-10, bad backoff, perTryTimeout or jitter); `SET092` warns when `attempts` is 0. `docs/oidc.md` now states that a discovery document without `code_challenge_methods_supported` is accepted.
- **Lint rule `SET090`.** Reports HTTPRoute rules whose filters a conforming controller refuses (`IncompatibleFilters`): `URLRewrite` with `RequestRedirect`, a repeated core filter, a missing or foreign filter block, `ReplacePrefixMatch` beside an `Exact` or regular-expression match, a mismatched path modifier, a redirect scheme other than http or https, a redirect port out of range. See `docs/lint-rules.md`.
- See `docs/probe-requests.md`.

### Dependency and tooling upgrades (checked 2026-11-23)

- Container base image moved from `gcr.io/distroless/static-debian12` to `static-debian13` (tag verified to exist). The binary is static, so nothing else changes.
- Already current, no change: the main module has no third-party dependencies; `conformance/` modules (`sigs.k8s.io/gateway-api` v1.7.0, the latest stable) were already at the newest versions `go get -u` offers; Go 1.27 (1.27.4 is current); `golang:1.27-alpine`; every GitHub Action pin is already on the latest major listed in the release process.
- Held back: Envoy Gateway v1.8.6 (CI helm install and docs) stays. v1.9.4 and v1.10.0 exist, but v1.10.0 has many breaking changes (session persistence cookies, health check protocol, OIDC, SecurityPolicy admission) and there is no cluster here to run the cluster smoke against it. K3s `v1.35.6-k3s1` stays for the same reason (`v1.37.2-k3s1` exists). `actions/configure-pages` v6 and `actions/attest-build-provenance` v4.1.0 were not verified against newer majors and are left alone.

## 0.9.0-rc1

Release candidate for 0.9.0: the same changes as the 0.9.0 section below.

## 0.9.0

### Closing the gaps with Envoy Gateway

Found by comparing Setura with Envoy Gateway. See `docs/envoy-gateway-parity.md` for what matches and what does not.

- **Load balancing and backends.** Round robin, least request, random and consistent hash (ring or Maglev, by header, cookie, source IP or query), slow start, zone preference and priority failover with a panic threshold, and external backends reached by DNS name, IP or unix socket (`kind: Backend`, ExternalName Services). New flags `--load-balancer`, `--zone`, `--dns-ttl-min`, `--dns-ttl-max`; lint rules `SET050` to `SET053`. See `docs/load-balancing.md`.
- **OIDC login and authorization.** The gateway runs the OIDC authorization-code flow with PKCE (sessions in an encrypted cookie, refresh, logout, silent deny for API calls), plus allow and deny rules by claim, scope, key, certificate, CIDR, method, path and header, CSRF checks, credential injection, `{claim:NAME}` header variables, and `--tls-cipher-suites` and `--tls-session-resumption`. Lint rules `SET060` to `SET065`. See `docs/oidc.md`, `docs/authorization.md`.
- **Traffic shaping.** Shared rate limits across replicas through Redis (hand-written client, no Lua, with an outage fallback), gzip and deflate compression, per-listener and per-IP connection limits, TCP keepalive, HTTP/2 settings, bandwidth limits, `--request-id`, and a gRPC-web bridge. Lint rules `SET070` to `SET076`. See `docs/shared-rate-limits.md`, `docs/traffic-shaping.md`. HTTP/3, brotli and zstd are still not included.
- **Envoy Gateway compatibility.** With `--envoy-compat`, the controller reads `BackendTrafficPolicy`, `ClientTrafficPolicy`, `SecurityPolicy`, `HTTPRouteFilter` and `Backend`, applies Envoy Gateway precedence and merge rules, translates what Setura can enforce, and writes `Accepted`, `Conflicted` and `Overridden` conditions that list every ignored field. A security policy with a field Setura cannot enforce refuses the targeted traffic instead of serving it open. `setura migrate convert --compat-report` and the generated `docs/envoy-gateway-compat.md` list every field. Lint rules `SET080` to `SET083`. See `docs/envoy-compat.md`.

### Found by converting about 40 repositories

Everything in this part comes from converting about 40 repositories from Envoy and ingress controllers to Setura and testing the result on a real K3s cluster. It was prepared as 0.8.0 and ships as part of 0.9.0.

- **Responses and limits.** A rule can answer with a fixed status, body and headers (`setura.zyvor.dev/direct-response`), carry its own token bucket (`setura.zyvor.dev/rate-limit`, key route, client-ip or header), and override request body and stream idle limits. New flags: `--max-request-body`, `--max-header-bytes`, `--header-read-timeout`, `--idle-timeout`, `--stream-idle-timeout`, `--normalize-path`, `--merge-slashes`, `--reject-escaped-slashes`, `--tls-min-version`, `--tls-max-version`. Lint rule `SET030`. See `docs/direct-response.md`, `docs/limits.md`.
- **Identity, headers and logs.** Client certificates can be restricted by SAN or CN (`--client-allow-san`, `--client-allow-cn`, exact or `*.suffix`), `--client-cert-xfcc` adds `X-Forwarded-Client-Cert`, header modifiers accept `{client_ip}`, `{request_id}`, `{host}`, `{scheme}` and `{listener}`, `--access-log-exclude` and `--access-log-sample` trim the log, and GRPCRoute gets the same JWT, API key and address policy as HTTPRoute. See `docs/client-cert-authz.md`, `docs/headers-and-logs.md`.
- **Install and cluster ops.** `setura gateway install` takes `--service-type`, `--node-port`, `--listener-port`, `--external-traffic-policy`, `--host-network`, `--replicas`, `--arg`, `--resources`, `--node-selector`, `--crds`, `--no-admin-secret` and `--admin-token-secret`, so nothing needs patching by hand. `gateway install --check` and `doctor gateway --kube` detect missing or too-old Gateway API CRDs, `setura gateway status` shows Accepted, Programmed and ResolvedRefs with reasons, and two Gateways that clash on a port now get a message naming the other Gateway. See `docs/install-options.md`, `docs/cluster-troubleshooting.md`.
- **AI gateway.** AI routes (`setura.zyvor.dev/ai`) for OpenAI-style and Anthropic APIs: token accounting from JSON and streamed responses, token and cost budgets per API key, JWT claim or tenant, provider failover, provider keys held by the gateway, an exact-match prompt cache and PII redaction. `setura gateway ai-usage`, lint rules `SET040` to `SET047`. See `docs/ai-gateway.md`.
- **API metering and plans.** `--plans` turns on per-key quotas and plans with soft and hard limits, calendar or rolling windows, usage persistence (`--usage-state`), `setura usage` and `setura usage invoice`, and lint rules `SET020` to `SET022`. See `docs/metering-plans.md`.
- **Shadow-API discovery and contract drift.** `--learn` records the endpoints actually served (names only, never values or bodies), `setura contract learn|show|export|diff` finds shadow, zombie and drifting APIs against an OpenAPI spec, `--contract-spec` with `--contract-enforce monitor|block` rejects undocumented endpoints, and the dashboard has an Inventory page. See `docs/contract.md`.
- **Game-day chaos and pull-request checks.** Faults (latency, abort, reset, truncate, throttle) with a mandatory expiry, an admin kill switch and a safety guard that stops an experiment when the SLO burns (`setura chaos run|stop|status`, lint rule `SET031`), and `setura pr-check` reports how much recorded traffic a config change would route differently, with a ready-made GitHub Action. See `docs/chaos.md`, `docs/pr-check.md`.
- **Behaviour changes.** The `setura-gateway-admin` Secret is still printed by `gateway install` by default; use `--no-admin-secret` or `--admin-token-secret NAME` to keep a stable token. Policy on gRPC now runs after route matching, so an unmatched call is `UNIMPLEMENTED` even without a client certificate.

## 0.7.0

- **Gateway API 1.5 in the built-in gateway.** HTTPRoute `CORS` (with preflight) and `ExternalAuth` filters, `BackendTLSPolicy` (TLS and mTLS to backends), `timeouts.backendRequest`, session persistence, `ListenerSet`, static Gateway addresses, `matchExpressions` selectors, rule `name`, and basic `TCPRoute` and `UDPRoute`. See `docs/gateway-api-1-5.md`.
- **Traffic security.** JWT validation (RS256, ES256, EdDSA, cached JWKS), API key and basic auth, IP allow and deny lists, client-certificate validation, OCSP stapling, and admin-endpoint authentication (`--admin-token`). `setura gateway hash` makes the stored hashes; lint rules `SET016` to `SET019`. Secrets are redacted everywhere. See `docs/security.md`.
- **Certificates and protocols.** Built-in ACME (HTTP-01, TLS-ALPN-01, DNS-01 hook), certificate and CA reload from watched Secrets and files, PROXY protocol in and out, HTTP/2 to plaintext upstreams, and `--alt-svc`. HTTP/3 is deliberately not included; `docs/http3.md` explains why. See `docs/certificates.md`.
- **Operator UX.** The dashboard paints real content on first load, gains a **Changes** page (what changed, rollout history, what a rollback would do), a command palette (Cmd or Ctrl K) and a theme toggle. New `setura top` (live terminal view), `setura init` (scaffold a gateway from `host=upstream` pairs or an OpenAPI file) and `setura doctor gateway`. Unknown flags now suggest the right one. See `docs/top-init-doctor.md`.
- **`setura migrate convert`.** Turns Ingress, Envoy Gateway, Traefik and simple nginx configs into Gateway API YAML. What has no equivalent becomes an explicit TODO and a report entry, never a silent drop, and the result is round-trip checked. See `docs/migrate-convert.md`.
- **Observability integrations.** A pinned metrics catalog with OpenMetrics exemplars, a Grafana dashboard, ten Prometheus alerts with runbooks (`setura gateway install --with-monitoring`), OTLP over gRPC, syslog and Loki log sinks, `setura slo` burn-rate reports, and a Netra scraping guide. See `docs/netra.md`, `docs/slo.md`, `docs/runbooks.md`.
- **Performance and proof.** A pooled copy buffer cuts per-request memory by about two thirds; benchmarks, the `setura load` generator, `--pprof`, fuzz targets for every untrusted parser, and a CI stress job. Measured numbers and method in `docs/performance.md`.
- **Distribution.** `setura licence verify` (offline `ZYV1.` keys; Setura works without one), cosign-signed releases with SLSA provenance and SBOMs, `.deb` and `.rpm` packages, a Helm chart, systemd units, and an `install.sh` that verifies signatures. See `docs/licensing.md`, `docs/release-process.md`.
- **Fixes.** A data race on the leader-election pointer; `X-Request-Id` returned twice when the upstream echoes it; the dashboard counted a backend's requests once per referencing rule; several timing-dependent tests.

Known limits: the gateway has not passed the upstream conformance suite; ACME has only run against a fake CA; TCPRoute and UDPRoute are basic; gRPC routes get no auth policies; Netra's collector shows mean latency but not percentiles.

## 0.7.0-rc3

Third release candidate. rc2 shipped and its signatures and provenance verify, but it exposed two release-pipeline bugs: the container image build failed (the Dockerfile did not copy the new `grafana` package that the monitoring rules import), and the binaries were stamped `+dirty` because the release notes were written into the work tree before the build. Both are fixed. Otherwise identical to the 0.7.0 list below.

## 0.7.0-rc2

Second release candidate. rc1 could not ship: a golden-frame test for `setura top` printed a percentile that differed by one millisecond between Apple-silicon and Linux (fused multiply-add), so the release job failed its tests. Fixed by snapping quantiles to a fixed precision; the suite now passes on both architectures. Otherwise identical to the 0.7.0 list below.

## 0.7.0-rc1

Release candidate for 0.7.0, and the first run of the signed release pipeline (cosign signatures, SLSA provenance, SBOMs, `.deb` and `.rpm` packages and the Helm chart). It is a pre-release: it does not move the `latest` image tag. The contents are the 0.7.0 list below.

## 0.6.0

The built-in gateway grows up, and Setura gets a dashboard and a migration check.

- **GRPCRoute and TLSRoute.** gRPC over h2c and h2 with service and method matching, streaming and trailers, and gateway errors returned as gRPC statuses. TLS passthrough routes by SNI (exact and wildcard hostnames, weighted backends) without terminating TLS. See `docs/grpc-tls-routes.md`.
- **Resilience.** Route `retry` (codes, attempts, backoff) with a retry budget, passive outlier ejection with exponential backoff, active health thresholds, and weights that renormalise around unavailable backends. See `docs/resilience.md`.
- **Observability and protection.** Structured JSON or text access logs, W3C trace propagation with optional OTLP/HTTP export, local token-bucket rate limiting by IP, route or header, and Prometheus `/metrics` on the admin endpoint. See `docs/observability.md`.
- **`setura ui`.** A read-only, dependency-free live dashboard with an interactive route map, traffic-split bars and a live feed, also available as `--ui` on `gateway` and `watch`. Loopback by default, a bearer token is required elsewhere. See `docs/ui.md`.
- **`setura migrate check`.** Compares Ingress rules with their converted Gateway API routes, offline or live, and flags nginx annotations that have no equivalent. Handles named ports, GRPCRoute, TLSRoute, IngressClass and TLS secrets. See `docs/migrate.md`.
- **Multi-cluster and history.** `--context a,b,c` and `--all-contexts` on `check`, `snapshot`, `gate` and `lint`; `setura history` summarises uptime, latency and regressions from `watch --history`; `watch` alerts to a webhook or Slack on failure and recovery only. See `docs/multi-cluster.md` and `docs/alerting.md`.
- **`setura why`.** Explains a routing decision: every listener, route and rule considered, the precedence rule that decided it, filters as their effect on the request, backend odds and the request the backend would receive. It shares one matching implementation with the live proxy, and an equivalence test keeps them in step. Also an admin `/why` endpoint. See `docs/why.md`.
- **`setura replay`.** Replays a JSON access log (plain, gzip or stdin, streamed) through two gateway configs in-process and reports routes, backends, outcomes and weights that would change, with `--fail-on` for CI. See `docs/replay.md`.
- **Guarded rollout.** `setura gateway rollout` lints, backs up, swaps the config atomically, waits for the gateway to confirm, probes, optionally steps canary weights, and rolls back automatically on failure or interrupt. `gateway history` and `gateway rollback` manage the backups. See `docs/rollout.md`.
- **Shadow diff.** A RequestMirror that compares status, headers, body (JSON-aware, ignorable paths) and latency delta without affecting the client, with `/shadow`, Prometheus counters, a dashboard card and `setura shadow --fail-under`. See `docs/shadow.md`.
- **Conformance harness.** A separate module and weekly workflow that run the upstream Gateway API conformance suite (v1.7.0, GATEWAY-HTTP) against the built-in gateway. No results are published yet and the gateway makes no conformance claim.
- **Toolchain.** Go 1.27 and current GitHub Actions.

- **Connection detail.** Access-log lines now carry client IP and port, listener and protocol, TLS version, cipher, SNI and ALPN, the exact upstream address, upstream timings and reuse, retry attempts, and gRPC service, method and status. A bounded connection history and the open connections are served on the admin `/connections` endpoint, in a dashboard Connections panel, and by `setura connections`. Query strings are removed from logged paths unless `--log-query` is set. See `docs/connections.md`.
- **Resilience and operations.** Cross-backend retries, per-try timeouts and jitter, circuit breaking, health state that survives reloads, a `resilience` config block, OTLP export retries, access-log rotation, trusted proxies, `--rate-limit-share`, gRPC deadlines, retries and health checks, and TLS termination on `TLS` listeners.
- **Kubernetes controller.** Watch streams instead of polling (with `--poll` as the fallback), Lease-based leader election, status cleanup for detached routes, Gateway `status.addresses`, and `--expose-gateway-ports`.
- **Replay, why and shadow, deeper.** `why` models retry, rate-limit and trace behaviour; `replay` reads text and Common Log Format logs and models gRPC, SNI and policy changes; shadow diff works through a Kubernetes annotation, compares gRPC calls and large bodies, and can persist results; rollout recovers stale locks and judges gateway metrics. New lint rule `SET015`.

Known limits: rate limits are per process; gRPC streaming calls are not retried or circuit-broken; the controller and the conformance harness have not been run against a real cluster; no TCPRoute or UDPRoute.

## 0.5.1

The first release with everything below. `v0.5.0` was tagged but never released: its release build stopped at a flaky hot-reload test (a test race, not a gateway bug), so 0.5.1 carries the fixed test and no code changes to the gateway itself.

- **Built-in gateway: no Envoy required.** `setura gateway run|up|install` is a Gateway API data plane in pure Go inside the same binary: HTTP/HTTPS listeners, TLS with SNI, weighted routing with the spec's match precedence, header, redirect, rewrite and mirror filters, hot reload, lint-gated config, Gateway API status, an admin API, and an in-cluster controller mode. See `docs/builtin-gateway.md` for what is and is not implemented.
- **`echo`**: a tiny identity backend. The quickstart and the demo manifest no longer need Python.

- **`watch`**: continuous probing with state-change events, Prometheus `/metrics`, and a JSON-lines history.
- **`bench`**, **HTTP/2** (`--http2`) and **`grpc-health`**.
- **mTLS**: client certificates, minimum TLS version, certificate and expiry evidence in the TLS stage, and a `certs` command.
- **Lint**: rules `SET010` to `SET014` (GRPCRoute, TLSRoute, ReferenceGrant, `allowedRoutes`, weights). `SET004` becomes an error when a snapshot proves no ReferenceGrant matches. SARIF and GitHub annotation output, baselines, `--disable` and `--severity-override`. Snapshots also capture GRPCRoute, TLSRoute and ReferenceGrant (still `setura.route-specs/v1`).
- **CI integrations**: a reusable GitHub Action, a pre-commit hook, `check --sarif` and `--format github`.
- **AI**: OpenAI-compatible local providers, `--redact`, an allowlisted `--suggest`, and `--max-evidence`.
- **Terminal**: new human output with color controls (`--color`, `NO_COLOR`, `--ascii`), grouped help, suggestions for typos. JSON output is unchanged.
- **Distribution**: `install.sh`, a Homebrew formula template, a man page (`setura man`), a GHCR image workflow and an SBOM script.

## 0.4.0

- **Rewritten in Go.** One static binary for macOS and Linux (arm64 and amd64), a distroless container image, and no runtime to install. CLI flags, exit codes and JSON output keep the 0.3.0 shape.
- **New: `lint`.** Offline static analysis of Gateway and HTTPRoute specs with nine stable rule IDs (`SET001` to `SET009`), text and JSON output, and `--strict`.
- **New: response assertions.** `check` cases and `explain` accept response headers, body text and a latency budget (`headers`, `body_contains`, `max_ms`; `--header`, `--body-contains`, `--max-ms`). Probe results gain an `assert` stage.
- **New: `completion`** for bash, zsh and fish, and `version`.
- `ai` understands lint reports.
- Release workflow builds checksummed archives for four platforms; CI runs the suite with the race detector.
- Licensed under the Zyvor Production License v1.0.

## 0.3.0

Python edition: route map and local AI evidence, `impact`, `gate`, `compare`, `snapshot` and `diff`.
