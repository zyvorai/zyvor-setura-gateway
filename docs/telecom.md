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
| UDP (opaque) | Supported | `UDPRoute`: a session per client address, idle timeout `--udp-idle-timeout`, at most 65536 sessions; further clients are dropped |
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
  skips where the host does not accept IPv4 on an IPv6 wildcard socket.
- The gateway binds to `--bind`, not to the addresses on the `Gateway`
  resource ([Gateway API](gateway-api-1-5.md)).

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

## Performance

The only published numbers are from a loaded Mac ([performance](performance.md)).
No throughput or latency figure exists for Linux, for the UDP path at high
packet rates, or for telecom hardware. Do not infer one.

## Not tested

- Real telecom traffic of any kind (GTP, Diameter, SIP, 5G SBA).
- UDP behaviour at high packet-per-second rates.
- The Gateway API conformance suite on a cluster (see [the roadmap](../ROADMAP.md)).

## Reporting a gap

Open an issue naming the protocol, the traffic pattern, the rates you need,
and what you saw.
