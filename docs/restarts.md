# Restarts and upgrades without dropped requests

The controller pod is also the data plane, so replacing it must not close the door
on traffic that is still being sent to it. A load balancer or kube-proxy learns that
a pod is going away a moment after the pod does.

## What happens when the gateway is stopped

On the first `SIGTERM` (or Ctrl-C):

1. **Delay** (`--shutdown-delay`). `/ready` answers 503 at once and `/live` stays 200.
   The status Lease is released so another replica takes over. Listeners stay open,
   new connections are accepted and served, and configuration changes (endpoints
   included) are still applied. HTTP responses ask the client to move on:
   `Connection: close` on HTTP/1.1, `GOAWAY` on HTTP/2. Upgrade requests are left alone.
2. **Drain** (`--shutdown-timeout`). The listeners close. Open requests, upgraded
   connections (WebSocket and the like), TCP and TLS passthrough connections get this
   long to finish, then they are cut. UDP sessions end as soon as the drain begins,
   unless `--udp-drain-grace DUR` is set: then existing sessions keep relaying for up to `DUR`
   (or until they are all idle, or the drain timeout, whichever is first) while new clients
   are refused, and the UDP port closes after that. The default is 0. Keep `DUR` below
   `--shutdown-timeout`, and the pod grace period above delay + timeout.
3. The access log and usage state are written and the process exits.

A second signal ends the process at once. `/status` shows `"draining": true`.

| | `--shutdown-delay` | `--shutdown-timeout` |
| --- | --- | --- |
| `gateway run --config`, `gateway up` | 0 | 20s |
| `gateway run --kubernetes` | 5s | 20s |
| Manifests of `gateway install` and the Helm chart | 10s | 30s |

The Kubernetes defaults add up to less than the default grace period of 30 seconds,
so a Deployment written before these flags existed is not killed mid-drain.

## What the Kubernetes manifests set

`setura gateway install` and the Helm chart print:

| Setting | Value | Why |
| --- | --- | --- |
| `strategy.rollingUpdate` | `maxSurge: 1`, `maxUnavailable: 0` | The new pod is ready before the old one is stopped. |
| `minReadySeconds` | 5 | The new pod's endpoint has time to reach the nodes. |
| `terminationGracePeriodSeconds` | delay + timeout + 10 | The kubelet does not kill a draining pod. |
| `readinessProbe` | `/ready` every 2s, `failureThreshold` longer than the delay | See below. |
| `livenessProbe` | `/live` | A draining pod is not ready, and must not be restarted for it. |
| With `--replicas 2` or more | `PodDisruptionBudget` (`maxUnavailable: 1`), `topologySpreadConstraints` over nodes | A node drain takes one replica at a time. |

`--shutdown-delay` and `--shutdown-timeout` of `gateway install` (chart:
`shutdown.delaySeconds`, `shutdown.timeoutSeconds`) change the flags and the grace
period together. Passing them through `--arg` is refused for that reason.

**Why the readiness threshold is long.** `/ready` fails as soon as shutdown begins,
but Kubernetes counts a terminating pod as *serving* until the probe has failed
`failureThreshold` times. When a single replica's pod is deleted (`kubectl delete
pod`, an eviction) there is no other endpoint until the replacement is ready, and
kube-proxy sends traffic to a terminating endpoint only while it is serving. A short
threshold would cut that traffic off in the middle of the delay.

**There is no `preStop` hook.** The delay runs inside the process, where it can fail
readiness and tell clients to reconnect elsewhere; the image has no shell, and the
`sleep` action needs a recent Kubernetes. If you add a hook, add its duration to
`terminationGracePeriodSeconds`.

**Upgrading from a release without this.** Apply the new manifests with the new image:
older images do not know the two flags. The pod being replaced during that one upgrade
still runs the old code and can drop requests.

## Running two or more replicas

Every replica serves traffic; `--leader-elect` (set by `install`) lets one of them
write status, and a stopping leader hands the Lease over at once. State that is not
in the Kubernetes API stays inside each pod:

| State | With several replicas |
| --- | --- |
| Session persistence tokens | Signed with a per-process key unless there is a shared one: see [session keys](#session-keys). |
| OIDC sessions | Shared: they are sealed with the policy's `cookieKeys`. |
| Rate limits | Per replica. Use `--rate-limit-share N`, or Redis for one shared count ([shared-rate-limits](shared-rate-limits.md)). |
| API plans and usage, AI budgets, learned contract | Per replica. |
| Circuit breakers, outlier ejection, health state | Per replica, rebuilt after a restart. |
| ACME certificates (`--acme-dir`) | Per pod directory. |
| `/metrics`, `/stats`, faults started through the admin endpoint | Per pod. |

Two replicas also cover what one cannot: a pod that crashes, and an eviction whose
replacement is slow to start.

### Session keys

A `sessionPersistence` token is only honoured by a gateway that holds the key that
signed it. Without a configured key every process makes its own, so a rollout ends
all sessions and, with two replicas, a client is pinned only while it keeps reaching
the same pod. Give all of them one key from a Secret:

    kubectl -n setura-system create secret generic setura-session \
      --from-literal=key="$(openssl rand -hex 32)"
    setura gateway install --session-key-secret setura-session ... | kubectl apply -f -

(chart: `sessionKeySecret`). The Secret is never printed, so re-applying does not
change it. The gateway reads it at start: after changing it, restart the Deployment,
and expect every session to be placed afresh. While a route uses session persistence
and a cluster gateway has no shared key, the route's `Accepted` condition and
`setura why` carry a warning. A key under 32 bytes is logged as a warning.

In a cluster the rule field `sessionPersistence` exists only in the experimental
channel of the Gateway API CRDs (`gateway install --crds --gateway-api-channel
experimental`); the standard channel's schema rejects it.

## What can still fail

This page is about replacing the gateway. Replacing the pods of a **backend** behind it can
still fail some requests: see [connect retries](resilience.md#connect-retries-on-by-default).

Graceful shutdown helps only a process that is asked to stop.

* **A hard kill**: `SIGKILL`, an out-of-memory kill, `--grace-period=0 --force`, a
  node that loses power. Open requests are lost, and new connections fail until the
  endpoint is removed or the container is back. After a node failure that takes as long
  as Kubernetes needs to notice the node, tens of seconds by default.
* **One replica, no replacement in time.** A rolling update waits for the new pod, so
  it needs room to schedule it. A deleted or evicted pod does not wait: if the
  replacement is not ready when the delay ends (image pull, no capacity, the node being
  drained is the only one) there is no gateway until it is. A longer delay narrows
  this; a second replica on another node removes it.
* **`--host-network`**: two pods cannot share the node's ports, so each node is without
  a gateway from the old pod's exit until the new one is ready.
* **Long requests and streams** that outlive delay plus timeout, WebSocket and TCP
  connections included, are cut. Raise `--shutdown-timeout` if yours are long.
* **Slow traffic removal.** A load balancer or a very large cluster that keeps sending
  new connections after the delay finds the listener closed: raise `--shutdown-delay`.
  With `externalTrafficPolicy: Local`, the external load balancer's health check must
  move traffic off the node within the delay.
* An idle HTTP/1.1 connection can be closed at the very moment its client sends on it.
  HTTP clients retry idempotent requests in that case; others see an error.

## How this is tested

`TestRolloutIsLossless` (in `internal/gateway`) puts two gateway instances behind a
balancer that learns of the removal 300ms late, keeps POST requests flowing and
stops the old instance. Without graceful shutdown about 4% of the requests in that
run fail with connection errors; with it, none do. It is an in-process test, not a
cluster; `TestDrain*` cover readiness, `GOAWAY`, upgraded connections, the timeout
and the Lease. `make e2e E2E_ARGS="--only graceful_shutdown"` runs the sequence
against the real binary.

## Measured on a cluster

One single-node K3s v1.36.6 VM (2 CPU, arm64), the manifests of `gateway install`,
and a load generator on the node sending `POST` requests (which are never retried
silently) to the gateway's ClusterIP: eight fast clients, half of them keeping their
connection, and two whose request takes 3 seconds; about 700 requests a second, 45
to 50 seconds per run. "Before" is the build of the previous commit on `main` with
its own manifests.

| Action | Replicas | Before: failed requests | After: failed requests |
| --- | --- | --- | --- |
| `kubectl rollout restart` (twice) | 1 | 72 and 48 | 0 and 0 |
| `kubectl delete pod` (twice) | 1 | 139 and 120 | 0 and 0 |
| `kubectl rollout restart` | 2 | not measured | 0 |
| `kubectl delete pod`, one of them | 2 | not measured | 0 |

Hard kills, with graceful shutdown, for comparison:

| Action | Replicas | Failed requests |
| --- | --- | --- |
| `kubectl delete pod --grace-period=0 --force` (twice) | 1 | 146, and 2 |
| Container killed with `SIGKILL`, first restart | 1 | 189: about 2s until the new container was ready |
| The same container killed again | 1 | 1966: 12s, because the kubelet backs off before the second restart |
| Container stopped without grace, one of two | 2 | 48 over 0.7s |

One node says nothing about slower endpoint propagation in large clusters, about
external load balancers, or about losing a node.
