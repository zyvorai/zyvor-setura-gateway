# Telecom and carrier use

What the built-in gateway can carry for telecom-style workloads today, what
it cannot, and what nobody has tested. It is a statement of facts for people
deciding whether to put it in front of such a workload, not a readiness
claim.

## Protocols

| Protocol | State | Notes |
|---|---|---|
| HTTP/1.1, HTTP/2, gRPC, gRPC-web | Supported | [protocols](protocols.md), [gRPC and TLS routes](grpc-tls-routes.md). Service-based interfaces that use HTTP/2 (for example 5G core SBA) are plain HTTP/2 to the gateway |
| TLS termination, TLS passthrough, mTLS | Supported | [limits](limits.md), [mTLS](mtls.md), [client certificate authorization](client-cert-authz.md). Minimum and maximum TLS version are flags |
| TCP (opaque) | Supported | `TCPRoute`: one connection per client, weighted backends, half-close preserved ([TCP and UDP routes](gateway-api-1-5.md#tcproute-and-udproute)) |
| UDP (opaque) | Supported | `UDPRoute`: a session per client address, idle timeout `--udp-idle-timeout`, at most 65536 sessions by default (`--udp-max-sessions`); further clients are dropped |
| PROXY protocol v1 and v2 | Supported | Accepted on TCP listeners from configured networks and optionally sent to a backend; IPv4 and IPv6 ([certificates and edge protocols](certificates.md#proxy-protocol)) |
| SCTP | Not supported | A listener with protocol `SCTP` is refused with `Accepted=False`, reason `UnsupportedProtocol` |
| GTP-U, GTP-C, Diameter, SIP, DNS as a protocol | Not understood | The gateway has no parser for them. Over UDP or TCP they pass as opaque bytes through a `UDPRoute` or `TCPRoute`; nothing has been tested with such traffic, so treat that as unverified |
| HTTP/3 (QUIC) | Not supported | Deferred, see [the roadmap](../ROADMAP.md) |
| Client certificate revocation (CRL, OCSP) | Not supported | On the roadmap |

## Addressing

- **IPv6 and dual stack:** TCP and UDP listeners bound to an IPv6 address
  relay to IPv6 backends, and a TCP listener bound to `::` answers IPv4 and
  IPv6 clients. These are covered by `internal/gateway/l4ipv6_test.go`. The
  tests skip where the host has no IPv6 loopback, and the dual-stack test
  skips where the host does not accept IPv4 on an IPv6 wildcard socket. CI
  sets `SETURA_REQUIRE_IPV6=1` (`make test-ipv6`), which turns a skip into a
  failure, so on CI they must run.
- **Binding a Gateway to an address (separating interfaces):** a Gateway
  with exactly one `IPAddress` entry in `spec.addresses` binds all of its
  listeners, TCP, UDP and HTTP, to that IPv4 or IPv6 address; a Gateway
  without one binds `--bind`. Run one Gateway per interface address (for
  example N2, N3 and N6 on different IPs) and give them different ports. The
  same port on two Gateways with different addresses is refused: a port is
  bound on one address only, and the later Gateway's listener is
  `Conflicted` with reason `AddressConflict`. The address must belong to the host; otherwise the
  listener is `PortUnavailable` and the Gateway `Programmed=False` with
  reason `AddressNotAssigned`. **This is a behaviour change:** releases
  before it reported a single `IPAddress` in status and kept serving on
  `--bind`, so a Gateway whose address is not on the host (a LoadBalancer IP
  in a pod, say) now stops serving; remove the entry or bind the address on
  the host. A type other than `IPAddress` or `Hostname`,
  or an IPAddress that does not parse, gives `Accepted=False`
  `UnsupportedAddress` and the Gateway's listeners are not served. This is
  covered by `internal/gateway/bindaddr_test.go`; the 127.0.0.2 test needs a
  host that routes all of 127/8 to loopback (Linux does, macOS does not) and
  skips otherwise.
- **Not supported:** binding to a network device (`SO_BINDTODEVICE`, or a VRF)
  needs a `syscall` socket option, which the standard `net` package does not
  expose portably, and the gateway takes no dependencies beyond the standard
  library. Bind to the interface's IP address instead. Several `IPAddress`
  entries on one Gateway are reported in `status.addresses` but not bound
  (the listeners keep `--bind`), and `Hostname` entries are reported only.
  A single Gateway therefore cannot listen on two addresses; use two
  Gateways.

## Operations

| Need | State | Where |
|---|---|---|
| Metrics | Supported | Prometheus `/metrics`, including `setura_gateway_l4_connections_total` and `_l4_failures_total` ([observability](observability.md)) |
| Tracing | Supported | W3C trace context, OTLP/HTTP-JSON export ([observability](observability.md)) |
| High availability | Supported | Kubernetes leader-election Lease, graceful shutdown, PodDisruptionBudget and topology spread ([restarts](restarts.md)); Redis-shared rate limits ([shared rate limits](shared-rate-limits.md)); [multi-cluster](multi-cluster.md) |
| Tenancy | API level only | Plans, quotas and metering per API key, JWT subject or tenant ([metering and plans](metering-plans.md)). There is no network slicing or per-slice isolation |
| Traffic marking | Not supported | No DSCP or QoS marking; the intended design is under [DSCP marking](#dscp-marking-not-implemented) |
| UDP drain | Supported, opt in | `--udp-drain-grace` keeps live UDP sessions relaying during shutdown ([restarts](restarts.md)) |

## DSCP marking (not implemented)

Nothing sets `IP_TOS` or `IPV6_TCLASS` today, so packets leave the gateway
with the default class. This is the design, written down before any code so
it can be reviewed; it is not a feature.

- **What:** an optional DSCP value (0-63) per listener, applied to the client
  facing socket (replies to the client), and optionally a second value for
  the backend-facing sockets (traffic to the backend).
- **How, stdlib only:** `net.ListenConfig.Control` and `net.Dialer.Control`
  with `syscall.SetsockoptInt` on `IPPROTO_IP`/`IP_TOS` (value `dscp << 2`) and
  `IPPROTO_IPV6`/`IPV6_TCLASS` for IPv6 sockets. It needs per-OS files
  (`//go:build unix`, a no-op elsewhere) and does not need cgo. UDP backend
  sockets are created in `dialBackend`, TCP ones in the same function, so both
  have one place to hook.
- **Where the value comes from:** a Gateway API listener has no field for it.
  The honest options are an annotation on the `Gateway` or a flag such as
  `--dscp PORT=VALUE`, and that choice needs a decision before code.
- **Caveats to test first:** on a dual-stack `::` socket the IPv4 and IPv6
  options differ and some kernels ignore one of them; routers and the cloud
  network may rewrite or clear DSCP; the NIC or CNI (SR-IOV VFs especially)
  may bypass the host QoS the value is meant to select. Verify with a packet
  capture before documenting any marking as working.

## Worked example: a UDP and TCP service

A telecom-style service that takes a UDP signalling flow and a TCP control
flow on the same Gateway. The service name `sigsvc` and the ports are
placeholders; the gateway treats the bytes as opaque, so this says nothing
about any particular protocol.

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: {name: sig, namespace: core}
spec:
  gatewayClassName: setura
  listeners:
  - {name: sig-udp, protocol: UDP, port: 3868}
  - {name: ctl-tcp, protocol: TCP, port: 5060}
---
apiVersion: gateway.networking.k8s.io/v1alpha2
kind: UDPRoute
metadata: {name: sig-udp, namespace: core}
spec:
  parentRefs: [{name: sig, sectionName: sig-udp}]
  rules:
  - backendRefs:
    - {name: sigsvc, port: 3868, weight: 3}
    - {name: sigsvc-canary, port: 3868, weight: 1}
---
apiVersion: gateway.networking.k8s.io/v1alpha2
kind: TCPRoute
metadata: {name: ctl-tcp, namespace: core}
spec:
  parentRefs: [{name: sig, sectionName: ctl-tcp}]
  rules:
  - backendRefs:
    - {name: sigsvc, port: 5060}
```

What to expect from it:

- A UDP client is pinned to one backend for the life of its session (client
  address and port); the weights apply when a session starts. A session ends
  after `--udp-idle-timeout` without a client datagram, so set it above the
  longest silence the protocol allows (keepalive interval) and no longer.
- A TCP connection is one client to one backend, chosen when it opens, with
  half-close preserved.
- Backend health is passive (outlier detection on dial failures). There are no
  UDP health checks, no rate limits on L4 listeners, and one route per
  listener (the oldest wins).
- For a rolling upgrade set `--udp-drain-grace` (see [restarts](restarts.md))
  so live UDP sessions are not cut at the first signal.
- Check the result with `setura why` and the metrics named under Operations.

## Sizing

- **Session cap.** One UDP listener holds at most 65536 sessions by default.
  `--udp-max-sessions N` changes it (1 to 1048576). A new client address
  beyond the cap is dropped, counted in
  `setura_gateway_udp_sessions_dropped_total{reason="full"}` (and, for
  compatibility, in `setura_gateway_l4_failures_total` with protocol `UDP`
  and empty route and backend). Datagrams from new clients refused during
  `--udp-drain-grace` are counted with `reason="draining"`. The gauge
  `setura_gateway_udp_sessions_max` reports the cap, so an alert can compare
  `setura_gateway_udp_sessions_open` with it (`open` is the total over all UDP
  listeners, the cap is per listener).
- **Occupancy.** Sessions alive are roughly the rate of new client address
  and port pairs times `--udp-idle-timeout`. At the default 30 s, 2000 new
  clients per second would fill the table. Clients behind a NAT or that
  change source port per request count once per port. Lowering the idle
  timeout, or raising the cap if memory and file descriptors allow, are the
  tuning knobs; watch `setura_gateway_udp_sessions_open` against
  `setura_gateway_udp_sessions_max` and any growth of
  `setura_gateway_udp_sessions_dropped_total{reason="full"}`.
- **File descriptors.** Each session holds one connected UDP socket to the
  backend. The process file descriptor limit (`ulimit -n`, the container
  runtime default) must exceed the sessions you expect plus the TCP and HTTP
  connections; the default of many container runtimes is lower than 65536.
- **Memory.** Each session runs a goroutine with a 64 KiB read buffer
  (`maxUDPDatagram`), so a full table is about 4 GiB of buffers before
  anything else. This is read from the code, not measured; size the memory
  limit from a measured `setura_gateway_udp_sessions_open` and the process
  RSS in your own load test, and treat 65536 sessions as needing several GiB.
  Shrinking the per-session buffer is a candidate change, not done.
- A UDP listener has one read loop, so one core handles the inbound datagrams
  of a listener; spread load over several listeners and ports if a single core
  is the limit.

## CPU manager and hugepages

These are Kubernetes settings guidance, not features of the gateway, and
none of it has been measured with this gateway.

- **CPU manager.** The gateway is a Go process, which scales its worker
  threads to the CPUs it sees. For stable latency, request whole CPUs with
  requests equal to limits (Guaranteed QoS) on a node whose kubelet runs the
  `static` CPU manager policy, so the pod gets exclusive cores. Set
  `GOMAXPROCS` to that integer (or use a Go release that honours the cgroup
  CPU limit), otherwise the runtime may start more threads than there are
  cores and be throttled. `setura gateway install --resources` sets requests
  and limits ([install options](install-options.md)).
- **NUMA.** With the `static` policy and the Topology Manager
  (`single-numa-node` or `best-effort`), the pod's cores and a NIC on the same
  node can be aligned. Without a measurement on your hardware, do not
  assume it helps.
- **Hugepages.** The gateway uses ordinary kernel sockets and Go-managed
  memory. It does not use DPDK or any hugepage-backed buffer, so requesting
  hugepages for it gains nothing; hugepages matter for the DPDK data-plane
  workloads that run beside it, not for the gateway.

## Performance

The only published numbers are from a loaded Mac ([performance](performance.md)).
No throughput or latency figure exists for Linux, for the UDP path at high
packet rates, or for telecom hardware. Do not infer one.

To produce a Linux figure, run the UDP relay benchmark on the host you care
about, on a quiet machine, and record the kernel, CPU, Go version and load:

```sh
go test ./internal/gateway -run '^$' -bench UDPRelay -benchtime 5s -count 5 -cpu 4
```

`BenchmarkUDPRelay` reports `pkts/s` (echo round trips per second, so the
gateway handles twice that many datagrams) for 64 and 512 byte payloads, with
a `direct` case without the gateway as the floor, and `lost` echoes. It is a
closed loop, with client, gateway and echo in one process and over loopback,
so it shows the cost of the relay in this process, not NIC or network limits
and not a capacity claim. Open-loop pps at line rate needs an external
generator and has not been run.

## Not tested

- Real telecom traffic of any kind (GTP, Diameter, SIP, 5G SBA).
- UDP behaviour at high packet-per-second rates.
- The Gateway API conformance suite on a cluster (see [the roadmap](../ROADMAP.md)).

## Reporting a gap

Open an issue naming the protocol, the traffic pattern, the rates you need,
and what you saw.
