<div align="center">

<img src="assets/zyvor-logo.svg" alt="Zyvor" width="72" height="72"/>

# Zyvor Setura

**Know what actually answers.** A built-in Gateway API gateway and a client-side verifier in one Go binary. No Envoy required.

[![CI](https://github.com/zyvorai/zyvor-setura-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/zyvorai/zyvor-setura-gateway/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/zyvorai/zyvor-setura-gateway?display_name=tag&sort=semver&color=0071e3&labelColor=1d1d1f)](https://github.com/zyvorai/zyvor-setura-gateway/releases)
[![Go](https://img.shields.io/badge/go-1.27+-00ADD8?logo=go&logoColor=white&labelColor=1d1d1f)](go.mod)
[![License: Zyvor Production](https://img.shields.io/badge/license-Zyvor%20Production-0071e3?labelColor=1d1d1f)](LICENSE)

[![Buy a license](https://img.shields.io/badge/Buy_a_license-0071e3?style=for-the-badge)](https://zyvor.dev/buy?utm_source=github&utm_medium=setura&utm_campaign=readme_hero)
[![Contact sales](https://img.shields.io/badge/Contact_sales-1d1d1f?style=for-the-badge)](mailto:sales@zyvor.dev?subject=Zyvor%20Setura)
[![Website](https://img.shields.io/badge/Website-66d4cf?style=for-the-badge&labelColor=1d1d1f)](https://zyvorai.github.io/zyvor-setura-gateway/)

[Dependencies](#dependencies) · [Quickstart](#quickstart) · [Commands](#commands) · [Lint](#lint-your-routes-before-traffic-does) · [Change safely](#change-it-without-guessing) · [Route map](docs/map-ai.md) · [Operators guide](docs/operators.md) · [Pricing](#pricing-and-licensing)

<img src="assets/hero.png" alt="Zyvor Setura: know what actually answers. A terminal shows setura explain passing DNS, TCP, TLS, HTTP and backend checks." width="100%">

</div>

---

A route can be **Accepted**, **Programmed**, and still send your users to the wrong application. Setura closes that gap from both ends:

- **A gateway of its own.** `setura gateway` is a Gateway API data plane written in Go and built into the binary: HTTP and HTTPS listeners, weighted routing, header and path matching, redirects, rewrites, TLS with SNI, hot reload and status reporting. **You do not need Envoy, Envoy Gateway or any other proxy.**
- **A verifier for any gateway.** Setura sends a real request down the client path and tells you which hop broke, who really answered, and whether it is safe to roll forward. It works against its own gateway, Envoy Gateway, Traefik, or anything that speaks HTTP.

It is one static Go binary for macOS and Linux. It reads through your existing `kubectl` credentials, never changes your cluster unless you ask it to, and uses only the Go standard library.

<div align="center">
<img src="assets/pipeline.png" alt="Setura checks DNS, TCP, TLS, HTTP and backend identity in order and stops at the first failure." width="100%">
</div>

## Why Setura

| | |
| --- | --- |
| **Client-side truth** | Probes originate at the CLI, bypass proxy environment variables, preserve the HTTP `Host` and TLS server name, and can pin a numeric address (`--address`) without touching DNS. |
| **Gates, not guesses** | `gate` requires current parent status *and* a streak of passing probes, and resets the streak if the route object changes while it is checking. |
| **Evidence you can cite** | Every result is structured JSON with per-stage state. `ai` extracts numbered evidence and can ask a local Ollama model, which must cite evidence IDs or its answer is rejected. |
| **No cluster needed to lint** | `lint` and `map` work on a saved snapshot, so route review runs on a laptop or in CI. |
| **Honest exit codes** | `0` passed, `1` an observed failure, `2` a setup or usage error. A typo never looks like an outage. |

## Dependencies

The `setura` binary is static and needs no runtime libraries. What you need depends on how you install it and which features you use.

| What you do | What it needs |
| --- | --- |
| Release archive with `install.sh` | `curl` (or `wget` together with `--version`), `tar`, `gzip`, `awk`, `sha256sum` or `shasum`, CA certificates. `cosign` is optional (signature check) |
| `.deb` / `.rpm` package ([docs/install.md](docs/install.md)) | Nothing beyond the package manager. The `.rpm` files of releases 0.9.0 and 0.9.1 are refused by `rpm` and `dnf`; use `install.sh` or the archive for those |
| `go install`, or building from source | Go 1.27 or later; for a checkout also `git` and `make` |
| Container image | Docker or a compatible runtime |
| Built-in gateway demo below, `explain`, `bench`, `lint` on a saved snapshot | The binary (`curl` to fetch the demo config) |
| Commands that read a cluster (`snapshot`, `inspect`, `publish`, `gate`, `doctor`, `map -n`, ...) | `kubectl` and a kubeconfig |
| In-cluster controller (`setura gateway install`) | `kubectl`, [Gateway API CRDs](docs/install-options.md#gateway-api-crds), and `openssl` if you create the admin token yourself |
| Helm chart | Helm 3 or later, `kubectl`, Gateway API CRDs |
| Envoy Gateway walkthrough below | `kubectl`, Helm 3 or later, a cluster, Envoy Gateway (installed with Helm) |
| `ai --provider ollama` | A local [Ollama](https://ollama.com/) with a model, or another OpenAI-compatible endpoint ([docs/ai.md](docs/ai.md)) |
| Shared rate limits | A Redis server that the gateway can reach ([docs/shared-rate-limits.md](docs/shared-rate-limits.md)) |
| `doctor gateway` naming the process on a busy port | `lsof` (optional) |
| `make test` | A C compiler (the tests run with `-race`) |
| `make e2e` | `bash` 4 or later, OpenSSL 1.1.1 or later, `curl`, `nc`, `xxd`, `gzip`; `jq` optional |

**macOS (Homebrew)**

```sh
# curl, tar and shasum ship with macOS, so install.sh needs nothing extra
brew install go                      # go install / build from source
brew install kubernetes-cli helm     # cluster commands and the Helm chart
brew install cosign                  # optional: verify release signatures
brew install ollama                  # optional: local model for `setura ai`
brew install colima docker && colima start   # optional: container image
xcode-select --install               # git, make and a C compiler
brew install bash openssl@3 jq       # only for `make e2e`; put bash and openssl@3 first on PATH
```

**Ubuntu / Debian**

```sh
sudo apt-get update
sudo apt-get install -y curl ca-certificates tar gzip openssl
sudo apt-get install -y git make build-essential          # build from source and test
sudo apt-get install -y docker.io                         # optional: container image
sudo apt-get install -y lsof jq netcat-openbsd xxd        # optional: doctor and `make e2e`
```

**Fedora / RHEL (and rebuilds such as Rocky Linux)**

```sh
sudo dnf install -y ca-certificates tar gzip openssl      # curl is preinstalled
sudo dnf install -y git make gcc                          # build from source and test
sudo dnf install -y moby-engine                           # optional, Fedora; on RHEL see https://docs.docker.com/engine/install/rhel/
sudo dnf install -y lsof jq nmap-ncat xxd                 # optional: doctor and `make e2e`; on RHEL 9 use vim-common instead of xxd
```

**Go on Linux.** Distribution packages can be older than 1.27 (Ubuntu 24.04 ships 1.22). Fedora and Rocky Linux 9 offered 1.27 at the time of writing (`sudo dnf install -y golang`, then check `go version`). Otherwise use the official archive, and compare its SHA-256 with the one on [go.dev/dl](https://go.dev/dl/):

```sh
ARCH=$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')
curl -fsSLO "https://go.dev/dl/go1.27.4.linux-${ARCH}.tar.gz"
sha256sum "go1.27.4.linux-${ARCH}.tar.gz"
sudo rm -rf /usr/local/go && sudo tar -C /usr/local -xzf "go1.27.4.linux-${ARCH}.tar.gz"
export PATH="$PATH:/usr/local/go/bin:$HOME/go/bin"   # `go install` puts setura in ~/go/bin
```

**`kubectl`, Helm and cosign on Linux** (cosign is optional):

```sh
ARCH=$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')
KUBECTL_VERSION=$(curl -fsSL https://dl.k8s.io/release/stable.txt)
curl -fsSLO "https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/${ARCH}/kubectl"
curl -fsSLO "https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/${ARCH}/kubectl.sha256"
echo "$(cat kubectl.sha256)  kubectl" | sha256sum --check && sudo install -m 0755 kubectl /usr/local/bin/kubectl

curl -fsSL https://raw.githubusercontent.com/helm/helm/main/scripts/get-helm-3 | bash   # the Helm project's install script

curl -fsSLO "https://github.com/sigstore/cosign/releases/latest/download/cosign-linux-${ARCH}"
curl -fsSLO https://github.com/sigstore/cosign/releases/latest/download/cosign_checksums.txt
grep " cosign-linux-${ARCH}\$" cosign_checksums.txt | sha256sum --check && sudo install -m 0755 "cosign-linux-${ARCH}" /usr/local/bin/cosign
```

**Cluster components.** Setura's own gateway needs the Gateway API CRDs, which neither it nor its chart installs:

```sh
kubectl apply --server-side -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.7.0/standard-install.yaml
```

Envoy Gateway is needed only for `publish` and the walkthrough below; its install command is there. Setura's own gateway does not use it.

## Quickstart

**Install** a release binary from [Releases](https://github.com/zyvorai/zyvor-setura-gateway/releases) (macOS and Linux, arm64 and amd64), or use any of these ([all options](docs/install.md)):

```sh
curl -fsSLO https://raw.githubusercontent.com/zyvorai/zyvor-setura-gateway/main/install.sh
sh install.sh --dry-run                    # checksum-verified installer, shows its plan first
sh install.sh                              # into ~/.local/bin; add that to PATH if it is not there
go install github.com/zyvorai/zyvor-setura-gateway/cmd/setura@latest
docker run --rm ghcr.io/zyvorai/zyvor-setura-gateway:latest version
setura version
```

**Release and `main`.** This README describes `main`. The latest release is 0.9.1: the binaries, `go install ...@latest` and the `latest` image give you that. It does not have what [CHANGELOG.md](CHANGELOG.md#unreleased) lists under Unreleased, for example `bench --threshold`, `{{name}}` variables in check files, `split --grpc` and `tls://`, `cors --expect-refused`, the `certs` table for several hosts and `--domain-expiry`, the `json`, `body_matches` and `retries` assertion keys, connect retries, graceful shutdown (`--shutdown-delay`), `--udp-max-sessions`, `--udp-drain-grace`, binding to a Gateway's `spec.addresses`, and path normalisation on by default. For those, build `main`: `go install github.com/zyvorai/zyvor-setura-gateway/cmd/setura@main`.

**Run a gateway and verify it in 30 seconds**, with no Kubernetes and no Envoy:

```sh
curl -fsSL --create-dirs -o examples/builtin-demo.json https://raw.githubusercontent.com/zyvorai/zyvor-setura-gateway/main/examples/builtin-demo.json   # not needed in a checkout
setura gateway up examples/builtin-demo.json
```

```text
demo backend orders-v1      http://127.0.0.1:19101
demo backend orders-v2      http://127.0.0.1:19102
serving setura-demo/dev/web http://orders.mactra.test (listening on 127.0.0.1:8080)
admin http://127.0.0.1:19000 (/ready /config /stats /status /shadow /contract)
```

The demo is a 90/10 canary. In another terminal:

```sh
setura explain http://orders.mactra.test:8080/checkout --address 127.0.0.1
setura bench   http://orders.mactra.test:8080/checkout --address 127.0.0.1 --requests 400 --concurrency 10
curl -s http://127.0.0.1:19000/stats      # per-route and per-backend counters
```

**Probe anything.** Setura also ships a tiny identity backend, handy for trying the verifier on its own:

```sh
setura echo --name hello --listen 127.0.0.1:9090
setura explain http://localhost:9090/ --backend hello
```

```text
  http://localhost:9090/

  ✓ dns      ok         addresses=['::1', '127.0.0.1']
  ✓ tcp      ok         peer=127.0.0.1
  – tls      unused
  ✓ http     ok         status=200 expected=200
  ✓ backend  ok         identity=hello
  – assert   unused

  ✓ Passed in 2.3 ms
```

**Already run Envoy Gateway?** Setura can publish and verify it too. Use an isolated K3s cluster, or a cluster whose kubeconfig your Mac can reach. Check `kubectl config current-context` first, because the demo fixture creates a namespace and a cluster-scoped GatewayClass.

```sh
helm install eg oci://docker.io/envoyproxy/gateway-helm --version v1.8.6 \
  -n envoy-gateway-system --create-namespace --wait --timeout 5m
kubectl apply -f examples/demo.yaml
kubectl -n setura-demo rollout status deployment/orders
kubectl -n setura-demo wait gateway/dev --for=condition=Programmed --timeout=180s
setura publish dev -n setura-demo --listener web
```

Then, from another terminal on the same machine:

```sh
setura explain http://orders.mactra.test:8080/checkout --address 127.0.0.1 --backend orders-v1
setura check examples/checks.json
setura inspect orders -n setura-demo
```

The `--address` override connects to `127.0.0.1` while keeping the URL's hostname, so no `/etc/hosts` edit is needed. Forwarding stops when you press Ctrl-C or the selected proxy pod exits; rerun `publish` after a pod is replaced.

## Commands

| Command | What it does |
| --- | --- |
| `publish GATEWAY --listener NAME` | Finds the single matching Envoy Service and runs `kubectl port-forward` on `127.0.0.1`. `--dry-run` prints the exact command. |
| `explain URL` | One HTTP/1.1 or HTTP/2 GET with per-stage evidence: DNS, TCP, TLS, HTTP, backend, assertions. Flags: `--json`, `--status`, `--backend`, `--address`, `--ca`, `--timeout`, `--header`, `--method`, `--request-header`, `--body-contains`, `--max-ms`, `--http2`, and mTLS (`--cert`, `--key`, `--tls-server-name`, `--min-tls`, `--warn-expiry-days`). |
| `check FILE` | Runs a JSON file of route assertions. `--junit FILE` writes JUnit XML, `--sarif FILE` writes SARIF, `--format github` emits workflow annotations. `{{name}}` references come from `--var`, `--vars-file` or `SETURA_VAR_name`. Expected `404`s can be positive assertions. |
| `gateway run\|up\|install` | The built-in Gateway API data plane: `up` runs a one-command local demo, `run --config FILE` serves a config with hot reload, `run --kubernetes` runs as an in-cluster controller, and `install` prints (never applies) the manifests. [Details](docs/builtin-gateway.md) |
| `echo --name NAME` | A tiny identity backend that answers with `X-Setura-Backend`, for demos and tests. |
| `watch URL...` | Re-probes on an interval and prints only state changes. `--listen` serves Prometheus `/metrics`, `--history` appends JSON lines. [Details](docs/watch.md) |
| `load URL` | A keep-alive load generator: requests per second, p50 to p99.9, errors, and the gateway's goroutines and memory. [Details](docs/performance.md) |
| `bench URL` | Repeated probes with p50/p90/p99 latency, error rate and status histogram, and budget flags that fail the run, including `--threshold 'p95<200'`. [Details](docs/assertions.md) |
| `split URL --expect NAME=WEIGHT...` | Sends requests (HTTP, gRPC with `--grpc`, or bare handshakes with a `tls://` URL) and checks the share each backend answered with against the expected weights (a statistical canary check, with tolerance and a minimum sample size). [Details](docs/probe-requests.md) |
| `cors URL --origin ORIGIN` | Sends the CORS preflight a browser would send and judges the answer against the Fetch rules (origin, methods, headers, credentials, max-age, Vary); `--expect-refused` asserts a hostile origin is refused. [Details](docs/probe-requests.md) |
| `grpc-health HOST:PORT` | Calls `grpc.health.v1.Health/Check` over TLS and HTTP/2. |
| `certs HOST:PORT...` | Prints and verifies the presented certificate chain, and fails when it is invalid or near expiry. Several targets or `--file` give a table sorted by soonest expiry; `--domain-expiry` adds each domain's registration expiry (RDAP). [Details](docs/assertions.md) |
| `ui` | A read-only live dashboard: route map, traffic split, findings with fixes, live feed. Also `--ui ADDR` on `gateway run` and `watch`. Loopback by default. |
| `why METHOD URL` | Explains a routing decision: every candidate, why it won or lost, filters, backend odds and the upstream request. |
| `replay --log F --before A --after B` | Replays an access log through two configs and reports the routing impact. |
| `gateway rollout\|history\|rollback` | Guarded config rollout with automatic rollback, and the backups it keeps. |
| `shadow` | Reads shadow-diff results from a running gateway; `--fail-under PCT` gates a rollout. |
| `migrate check` | Compares Ingress rules with their converted HTTPRoutes (offline or live) and flags nginx annotations with no Gateway API equivalent. |
| `history FILE` | Per-route uptime, p50/p95 and regressions from a `watch --history` file. |
| `top` | A live terminal view of requests, errors, latency, ejections and connections per route and backend. |
| `init` | Scaffolds a gateway config and checks file from `host=upstream` pairs or an OpenAPI JSON file, then lints it. |
| `doctor gateway` | One verdict on ports, certificates, backends, config, lint, clock skew and admin auth. |
| `migrate convert` | Converts Ingress, Envoy Gateway, Traefik or simple nginx configs to Gateway API YAML, with TODOs for anything that has no equivalent. |
| `slo` | Availability and latency SLO burn rates from probe history or the gateway's metrics. |
| `licence verify\|show` | Checks a signed licence key offline. Setura works without one. |
| `lint` | Static analysis of Gateway, HTTPRoute, GRPCRoute and TLSRoute specs with stable rule IDs. Text, JSON, SARIF and GitHub output, baselines, offline. |
| `gate ROUTE URL` | Requires current parent status and consecutive passing probes before a rollout proceeds. |
| `compare URL --target dns --target IP` | Probes one URL through DNS and specific addresses to find the node that answers differently. |
| `inspect ROUTE` | Per-parent route conditions with observed generation, Service ports and EndpointSlice readiness counts. |
| `listeners GATEWAY` | Listener attachment, supported kinds and conditions. |
| `snapshot` / `diff BEFORE AFTER` | Capture Gateway, route and ReferenceGrant specs, then compare. `diff` exits 1 when they differ. |
| `map` / `impact TARGET` | Render an interactive route graph, or list the routes that depend on a Service. |
| `ai REPORT` | Summarize saved evidence. Optionally ask a local model (`--provider ollama\|openai-compatible`), with `--redact`, `--suggest` and `--max-evidence`. |
| `capabilities` · `exposure` · `doctor` | GatewayClass features, Service exposure and overlapping LoadBalancer ports, and RBAC checks. |
| `completion bash\|zsh\|fish` · `man` · `version` | Shell completion, the manual page, and build info (`--verbose`). |

The global `--context` goes before the subcommand. Probe and check exit codes are `0` for passed assertions, `1` for an observed failure, and `2` for a usage or setup error.

## Assert more than a status code

A check case can require response headers, body text and a latency budget, on top of status and backend identity:

```json
[
  {
    "url": "https://orders.mactra.test/checkout",
    "address": "127.0.0.1",
    "backend": "orders-v1",
    "headers": { "X-Env": "staging" },
    "body_contains": "ready",
    "max_ms": 250
  }
]
```

A header value of `"*"` only requires the header to be present, `"!"` requires it to be absent and `"~REGEX"` matches it. `"json": {"$.status": "ok", "$.count": ">=3"}`, `"body_matches"` and `"retries"` are also accepted ([assertions, retries and certificate lists](docs/assertions.md)). The body check reads at most the first 1 MiB. Run the same file from a laptop, a CI job, or an in-cluster CronJob (see [`examples/cluster-check.yaml`](examples/cluster-check.yaml)).

## Lint your routes before traffic does

<div align="center">
<img src="assets/lint.png" alt="setura lint output showing two errors and two warnings with rule IDs SET002, SET004, SET005 and SET006." width="100%">
</div>

```sh
setura snapshot -n apps > snapshot.json   # one cluster read
setura lint --snapshot snapshot.json      # then fully offline
setura lint --snapshot snapshot.json --format json --strict
setura lint --snapshot snapshot.json --format sarif > lint.sarif   # GitHub code scanning
setura lint --snapshot snapshot.json --format github              # workflow annotations
```

| Rule | Severity | Catches |
| --- | --- | --- |
| `SET001` | error | HTTPRoute with no `parentRefs`, so no Gateway serves it |
| `SET002` | error | every `backendRef` in a rule has weight 0, so requests are dropped |
| `SET003` | warning | a rule with no backends and no redirect, which answers 500 |
| `SET004` | warning, or error | cross-namespace backend that needs a ReferenceGrant; an error when the snapshot captured ReferenceGrants and none matches |
| `SET005` | error | `sectionName` names a listener the Gateway does not declare |
| `SET006` | warning | route hostnames do not intersect the listener hostname |
| `SET007` | error | HTTPS or TLS listener with no `tls` block |
| `SET008` | error | duplicate listener name, or two listeners sharing port, protocol and hostname |
| `SET009` | warning | two routes match the same host and path on one parent |
| `SET010` | error | GRPCRoute with no `parentRefs` or no rules |
| `SET011` | warning | GRPCRoute or TLSRoute hostnames do not intersect the listener hostname |
| `SET012` | warning | ReferenceGrant with an empty `from` or `to` list |
| `SET013` | error | listener `allowedRoutes` does not admit the attaching route |
| `SET014` | error | negative or overflowing weights, or mixed Service and non-Service backends in one rule |
| `SET015` | error | shadow-diff block or `setura.zyvor.dev/shadow-diff` annotation is invalid, or names a rule that has no RequestMirror filter |
| `SET016` | warning | auth policy accepts any audience (JWT without audience) or fetches its JWKS over plain http |
| `SET017` | warning | auth policy stores an API key or basic auth password in clear text instead of a hash |
| `SET018` | error | auth block or `setura.zyvor.dev/auth` annotation is invalid or names a rule that does not exist |
| `SET019` | error | a Gateway API 1.5 field is invalid: CORS, ExternalAuth, BackendTLSPolicy, session persistence or backend timeouts |
| `SET020` | error | API plan file (`--plans`) does not parse or validate |
| `SET021` | warning | API plan file names a route that no HTTPRoute has |
| `SET022` | warning | API plan file maps an API key name that no route declares |
| `SET030` | error | direct-response, rate-limit or limits block is invalid, targets no rule or conflicts with backends or redirects |
| `SET031` | error | fault block is invalid, has no ttl or expires, or targets no rule |
| `SET090` | error | HTTPRoute rule filters the Gateway API rejects: `URLRewrite` with `RequestRedirect`, a repeated core filter, a filter without its block, `ReplacePrefixMatch` next to a non-prefix match, a bad redirect scheme or port |
| `SET040` to `SET047` | error or warning | AI route problems: invalid block, budget without identity, client-chosen identity, key over plain http, no auth, shared cache on an authenticated route, cost budget without prices, ignored backendRefs |

`lint` exits `1` on errors, and on warnings too with `--strict`. It reads declared specs only, so it cannot see controller status or runtime behavior. List the rules any time with `setura lint --rules`; details are in [docs/lint-rules.md](docs/lint-rules.md).

**Adopt it on an existing cluster** without fixing everything first: `--write-baseline base.json` records today's findings, then `--baseline base.json` reports only new ones. Tune with `--disable SET004,SET009` and `--severity-override SET004=error`.

## See the dependencies

```sh
setura map -n apps > routes.html                       # interactive, self-contained
setura impact Service/apps/orders --snapshot snapshot.json
```

[Open the live sample map](https://zyvorai.github.io/zyvor-setura-gateway/route-map.html) or read the [map and AI walkthrough](docs/map-ai.md). Impact walks declared references upstream and ignores zero-weight backends.

## A gateway of its own

`setura gateway` serves Gateway API routes directly from the binary. Its config is the same snapshot format the rest of Setura reads, plus a `backends` section mapping Services to upstream addresses, so one file can be linted, mapped, diffed, served and verified.

```sh
setura gateway run --config gateway.json                 # serve, reload when the file changes
setura gateway run --config gateway.json --port-map 8080=18080 --bind 0.0.0.0
setura gateway run --kubernetes                          # in-cluster controller (class zyvor.dev/setura-gateway)
setura gateway install --namespace setura-system | kubectl apply -f -   # you decide when to apply
```

| Area | Implemented |
| --- | --- |
| Listeners | HTTP and HTTPS, TLS termination with SNI certificate selection, HTTP/2 via ALPN, WebSocket upgrade, wildcard hostnames, `allowedRoutes` |
| Matching | Path (exact, prefix, regex), headers, query parameters and method, with the spec's precedence rules |
| Backends | Weighted `backendRefs` (weight 0 is never served), round-robin endpoints, active health checks, outlier ejection, connect retries on another endpoint, retries with a budget, request timeouts, cross-backend retries, health state that survives reloads |
| Protocols | HTTPRoute, GRPCRoute (h2c and h2, streaming, trailers), TLSRoute (TLS passthrough by SNI), and opaque TCPRoute and UDPRoute (IPv4 and IPv6, `--udp-idle-timeout`, opt-in `--udp-drain-grace`) |
| Certificates | ACME (Let's Encrypt) with staging by default, certificate and CA reload from watched Secrets, PROXY protocol, h2c upstreams |
| Protection | BackendTLSPolicy (TLS and mTLS to backends), JWT, API key, basic auth, IP lists, client-certificate validation, Local token-bucket rate limiting (by IP, route or header), circuit breaking, trusted-proxy client IPs |
| Filters | Request and response header modification, redirects, URL rewrite, request mirroring, CORS (with preflight), ExternalAuth |
| Errors | 404 for no match, 500 for an invalid backend reference, 503 for a backend with no ready endpoint, 502 and 504 for upstream failures; `X-Setura-Backend` always names the backend that answered |
| Operations | Hot reload with zero dropped connections, [graceful shutdown and gateway rollouts without dropped requests](docs/restarts.md) (replacing *backend* pods can still [fail some requests](docs/resilience.md#connect-retries-on-by-default)), lint-gated config (a config with lint errors is refused and the old one keeps serving), JSON or text access log, W3C trace propagation with optional OTLP export, admin `/ready`, `/live`, `/config`, `/stats`, `/status` and Prometheus `/metrics` |
| Addressing | A Gateway with exactly one `IPAddress` in `spec.addresses` binds its listeners to it instead of `--bind`; an address the host does not own gives `Programmed=False` `AddressNotAssigned` and the Gateway stops serving ([telecom](docs/telecom.md#addressing)) |
| Kubernetes | Reads Gateways, HTTPRoutes, Services, EndpointSlices, Secrets and ReferenceGrants with the service account, writes Accepted, ResolvedRefs and Programmed status back |


**Honest limits.** Not implemented: HTTP/3 and ExtensionRef filters. Rate limits are counted per replica by default (`--rate-limit-share` approximates a fleet-wide rate); a rule can instead [count in Redis](docs/shared-rate-limits.md). TCPRoute and UDPRoute are basic (one route per listener, no UDP health checks, no rate limits on L4 listeners). Not supported: SCTP, DSCP marking (a design only), binding to a network device (`SO_BINDTODEVICE`, VRF) and one Gateway on several addresses. The Gateway API 1.5 features (CORS, ExternalAuth, BackendTLSPolicy, session persistence, ListenerSet, static addresses) are implemented but not yet verified by an upstream conformance run. TLS termination on `TLS` listeners forwards plain TCP to the backend. Kubernetes mode uses watches, leader election and status cleanup; its tests run against a fake API server, with restarts, rollouts and backend errors also measured on a single-node K3s ([restarts](docs/restarts.md)), and Secrets are refreshed on a resync interval. It has not passed the upstream Gateway API conformance suite (a harness is in `conformance/`) and has been load tested only on a shared Mac ([performance](docs/performance.md)), with no Linux, UDP packet-rate or telecom-hardware figure. A route that uses an unsupported filter is marked `Accepted=False` instead of being silently half-served. The admin endpoint is unauthenticated and loopback-only by default. If you need those features today, run Envoy Gateway and let Setura verify it. Full detail: [docs/builtin-gateway.md](docs/builtin-gateway.md).

For protocol and addressing coverage that matters to telecom-style workloads (what is supported, refused or untested), see [docs/telecom.md](docs/telecom.md).

## Change it without guessing

Setura is both the gateway and the thing that verifies it, so it can answer the questions that usually need a postmortem.

```sh
setura why GET http://orders.example.test:8080/checkout/pay --config gateway.json   # why did it go there?
setura replay --log access.jsonl --before old.json --after new.json --fail-on any   # what will this change break?
setura gateway rollout --config live.json --new candidate.json --checks checks.json  # apply, probe, roll back on failure
setura shadow --fail-under 99.5                                                      # does the new backend answer the same?
setura migrate check --ingress ingress.yaml --routes routes.yaml                     # Ingress vs converted HTTPRoute
setura gateway run --config gateway.json --ui 127.0.0.1:9090                         # live dashboard
setura pr-check --base live/ --head candidate/ --traffic access.jsonl --fail-if-changed-over 5  # how much traffic would move?
setura contract diff --spec openapi.json --learned inventory.json --fail-on shadow    # undocumented or drifting APIs
setura chaos run --plan gameday.json                                                 # faults with a safety guard and kill switch
```

| Question | Command | What you get |
| --- | --- | --- |
| Why did this request reach that backend? | [`why`](docs/why.md) | Every listener, route and rule considered, the precedence rule that decided it, filters as their effect on the request, backend odds, and the request the backend would receive. The same matching code the live proxy uses. |
| What will this config change break? | [`replay`](docs/replay.md) | Real access-log traffic run through the old and new config in-process: routes, backends and outcomes that would change, grouped by request shape. `--fail-on` gates CI. |
| Can I ship it safely? | [`gateway rollout`](docs/rollout.md) | Lint, back up, atomic swap, wait for the gateway to confirm, probe, optional progressive weights, automatic rollback on a failed check, a rejected reload or Ctrl-C. Plus `history` and `rollback`. |
| Does the new version answer the same? | [`shadow`](docs/shadow.md) | A mirror that compares status, headers, body (JSON-aware, ignorable paths) and latency without ever touching the client response. |
| Will my Ingress migration behave the same? | [`migrate check`](docs/migrate.md) | Ingress rules against converted Gateway API routes, offline or live, with nginx annotation hints, named ports, ReferenceGrants and IngressClass. |
| What is happening right now? | [`ui`](docs/ui.md), [`connections`](docs/connections.md) | A read-only live dashboard with a route map, traffic split, findings with fixes, and who connected to what. Loopback by default. |
| Which real traffic would this pull request move? | [`pr-check`](docs/pr-check.md) | Recorded traffic run through the base and head config: percent rerouted, per-route share, new 404s, a Markdown comment for the PR and a CI exit code. |
| Which APIs do we serve that nobody documented? | [`contract`](docs/contract.md) | Endpoints learned from traffic, diffed against an OpenAPI spec: shadow, zombie and drifting APIs, auth gaps; optional enforcement. |
| Does it survive failure, safely? | [`chaos`](docs/chaos.md) | Faults with a mandatory expiry, a blast-radius cap, a kill switch and a guard that aborts when the SLO burns. |
| Who used how much? | [`usage`](docs/metering-plans.md), [`gateway ai-usage`](docs/ai-gateway.md) | Per-key quotas and plans, usage export, invoices, and AI token and cost budgets. |

Across clusters and over time: `--context a,b,c` runs `check`, `snapshot`, `gate` and `lint` on several contexts ([multi-cluster](docs/multi-cluster.md)); `setura history` summarises `watch --history`; `watch` alerts to a webhook or Slack on failure and recovery only ([alerting](docs/alerting.md)).

## Watch it, graph it

```sh
setura watch https://orders.mactra.test/checkout --address 127.0.0.1 \
  --backend orders-v1 --interval 10s --listen 127.0.0.1:9464 --history probes.jsonl
```

`watch` prints one baseline line per target and then only **changes**: ok to failed, a different failing stage, a new backend identity. `--listen` serves `setura_probe_up`, `setura_probe_duration_seconds`, `setura_probe_stage_ok` and `setura_probe_total` at `/metrics` for Prometheus, bound to loopback unless you pass `--allow-remote`. See [docs/watch.md](docs/watch.md).

## mTLS, HTTP/2 and gRPC

```sh
setura explain https://api.mactra.test/ --http2 --cert client.pem --key client.key --warn-expiry-days 21
setura certs api.mactra.test:443 --warn-expiry-days 30
setura grpc-health api.mactra.test:443 --service orders.v1.Orders
setura bench https://orders.mactra.test/checkout --requests 500 --concurrency 20 --max-p99-ms 250
```

The TLS stage records the negotiated version, cipher suite, whether a client certificate was presented, and the server certificate's subject, issuer and days to expiry. A server that demands a client certificate fails with a message that tells you to pass `--cert` and `--key`. There is deliberately no `--insecure-skip-verify`. See [docs/mtls.md](docs/mtls.md) and [docs/protocols.md](docs/protocols.md).

## In your pipeline

A reusable [GitHub Action](docs/ci.md) downloads the release for the runner, verifies its checksum and runs any command; a [pre-commit hook](.pre-commit-hooks.yaml) lints snapshots before they land. SARIF and annotation output, baselines and exit codes are covered in [docs/ci.md](docs/ci.md).

## Local AI, with guardrails

`setura ai` turns saved evidence into numbered facts and, if you pass `--model`, asks a model on your own machine. Endpoints must be loopback or private-network unless you pass `--allow-remote`. `--redact` replaces IPs, hostnames, namespaces and header values with placeholders before anything is sent and restores them in the answer. `--suggest` prints next-step commands only if they pass a read-only allowlist (`setura ...`, `kubectl get|describe|logs`). See [docs/ai.md](docs/ai.md).

## A calm terminal

Human output is typographic and quiet: aligned stages, a one-line verdict with a `Next:` hint on failure, grouped help, and a "did you mean" for typos. Color follows `NO_COLOR`, `--color` and whether stdout is a terminal, and **JSON output never changes**: `check`, `doctor`, `gate` and `compare` print JSON when piped. See [docs/terminal.md](docs/terminal.md).

## How it fits with other tools

Setura is complementary to the tools that read cluster state:

| Tool | Good at | Setura adds |
| --- | --- | --- |
| [`gwctl`](https://github.com/kubernetes-sigs/gwctl) | Read-only inspection of Gateway API resources and attached policies | A real request through the listener, and an offline lint |
| [`egctl`](https://gateway.envoyproxy.io/docs/tasks/operations/egctl/) | Envoy Gateway config translation and status | Controller-neutral client checks and rollout gates, plus a gateway of its own so Envoy is optional |
| [Gateway API conformance suite](https://gateway-api.sigs.k8s.io/docs/conformance/) | Proving an *implementation* meets the spec | Proving *your routes* behave, on every deploy |

## Built into Zyvor Kubeza

[Zyvor Kubeza](https://github.com/zyvorai/zyvor-kubeza-public) is a small Kubernetes distribution for edge sites and private clouds, built on K3s, that ships Setura as its gateway in place of Traefik: the Gateway API CRDs and the controller are installed with the cluster, and `zkube doctor --smoke` sends a real request through it. You do not need Kubeza to use Setura, and Setura stays a separate product. A pre-release of Kubeza for testing is on its releases page.

## Verification

`make test` runs the suite with the race detector. Socket tests use real loopback HTTP and TLS servers with a certificate generated in the test, and Kubernetes responses are fixtures. See the [verification record](docs/verification.md) for exactly what has and has not been run on a live cluster.

## Pricing and licensing

Zyvor Setura is **source-available** under the **[Zyvor Production Licence v2.0](LICENSE)** (SPDX `LicenseRef-Zyvor-Production-2.0`, also in [LICENSES/](LICENSES/LicenseRef-Zyvor-Production-2.0.txt); see [NOTICE](NOTICE)). A 30-day trial is available on request from sales@zyvor.dev (a paid evaluation Order at no charge); production and any other use needs a paid Order under the Zyvor Production Licence v2.0.

| Plan | Price | For |
| --- | --- | --- |
| **Evaluate** | 30-day trial on request from sales@zyvor.dev (a paid evaluation Order at no charge) | Trying it out |
| **Production** | **USD 101** / cluster / year · INR 9,999 incl. 18% GST in India | Each cluster you gate, probe and lint in production |
| **Team** | **USD 505** / year for up to 10 clusters · INR 49,999 incl. 18% GST in India | Platform teams running several clusters |
| **Enterprise** | Custom | More than 10 clusters, supported releases, an SLA and a named contact |

Prices: INR includes 18% GST in India; US dollars are for customers outside India and exclude tax.

[![Buy a license](https://img.shields.io/badge/Buy_a_license-0071e3?style=for-the-badge)](https://zyvor.dev/buy?utm_source=github&utm_medium=setura&utm_campaign=readme_pricing)
[![Contact sales](https://img.shields.io/badge/Contact_sales-1d1d1f?style=for-the-badge)](mailto:sales@zyvor.dev?subject=Zyvor%20Setura)

Buy or get a quote at [zyvor.dev/buy](https://zyvor.dev/buy?utm_source=github&utm_medium=setura&utm_campaign=readme_license) · [Pricing](https://zyvor.dev/pricing?utm_source=github&utm_medium=setura&utm_campaign=readme_license) · [sales@zyvor.dev](mailto:sales@zyvor.dev). A 30-day trial key is available at [zyvor.dev/trial/start](https://zyvor.dev/trial/start).

If it helps you, you can donate any amount you like: <https://rzp.io/rzp/utwdYh3>. A donation is voluntary and supports development and maintenance. It is not a purchase: it buys no support, SLA, features, priority or license, and it is not tax-deductible (Zyvor AI Labs Private Limited is a company, not a charity). Zyvor Enterprise (supported releases, SLAs, a named contact and enterprise features) is separate: [sales@zyvor.dev](mailto:sales@zyvor.dev).

## Contributing and security

Source contributions are by arrangement with Zyvor AI Labs ([sales@zyvor.dev](mailto:sales@zyvor.dev)); see [CONTRIBUTING.md](CONTRIBUTING.md); this repository's own CI is described in [CI runners](docs/CI_RUNNERS.md). Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md). Release notes are in [CHANGELOG.md](CHANGELOG.md).

<div align="center">

Copyright © 2026 Zyvor AI Labs Private Limited · [zyvor.dev](https://zyvor.dev)

</div>

## License

**Free, with no order** ([Setura Gateway Free Use Addendum](FREE-USE-ADDENDUM.md)): evaluate on any number of nodes for 60 days (no production use), or run up to 3 nodes, production included. This applies where other text here says a paid order is needed.
