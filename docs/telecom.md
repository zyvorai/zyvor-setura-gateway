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
| Traffic marking | Not supported | No DSCP or QoS marking |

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
