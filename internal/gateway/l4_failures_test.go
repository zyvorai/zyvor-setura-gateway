package gateway

import (
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func l4Metrics(s *Server) string {
	var sb strings.Builder
	s.WriteMetrics(&sb)
	return sb.String()
}

// A backend that exists but has no ready endpoints counts as a failed TCP
// connection and the client's connection is closed without a byte.
func TestTCPRouteNoReadyEndpointsCountsFailure(t *testing.T) {
	res := m{gwKeyT + "gw": l4Gateway("TCP", 9010), tcpKeyT + "r": l4Route("", 0, ref("idle", 1))}
	s := startServer(t, snapRes(res, map[string]any{"idle": m{"endpoints": []any{}}}, nil), func(o *Options) { o.PortMap[9010] = 0 })
	c, err := net.Dial("tcp", s.Addr(9010))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if n, err := c.Read(make([]byte, 8)); n != 0 || err == nil {
		t.Fatalf("want a closed connection, got %d %v", n, err)
	}
	waitFor(t, "TCP failure metric", func() bool {
		return strings.Contains(l4Metrics(s), `setura_gateway_l4_failures_total{protocol="TCP",route="TCPRoute/t/r",backend="t/idle:80"} 1`)
	})
}

// A listener with no route attached accepts and drops, counted as a failure
// with an empty route and backend.
func TestTCPListenerWithoutRouteDropsAndCounts(t *testing.T) {
	res := m{gwKeyT + "gw": l4Gateway("TCP", 9011)}
	s := startServer(t, snapRes(res, nil, nil), func(o *Options) { o.PortMap[9011] = 0 })
	c, err := net.Dial("tcp", s.Addr(9011))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if n, err := c.Read(make([]byte, 8)); n != 0 || err == nil {
		t.Fatalf("want a closed connection, got %d %v", n, err)
	}
	waitFor(t, "TCP failure metric", func() bool {
		return strings.Contains(l4Metrics(s), `setura_gateway_l4_failures_total{protocol="TCP",route="",backend=""} 1`)
	})
}

// Bytes relayed in each direction are counted per route and backend.
func TestTCPRouteCountsBytesBothWays(t *testing.T) {
	back := tcpBackend(t, "B") // answers "B:" then echoes
	res := m{gwKeyT + "gw": l4Gateway("TCP", 9012), tcpKeyT + "r": l4Route("", 0, ref("b", 1))}
	s := startServer(t, snapRes(res, map[string]any{"b": back}, nil), func(o *Options) { o.PortMap[9012] = 0 })
	c, err := net.Dial("tcp", s.Addr(9012))
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(c, "0123456789")
	c.(*net.TCPConn).CloseWrite()
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	got, _ := io.ReadAll(c)
	c.Close()
	if string(got) != "B:0123456789" {
		t.Fatalf("relayed %q", got)
	}
	waitFor(t, "byte counters", func() bool {
		out := l4Metrics(s)
		return strings.Contains(out, `setura_gateway_l4_bytes_in_total{protocol="TCP",route="TCPRoute/t/r",backend="t/b:80"} 10`) &&
			strings.Contains(out, `setura_gateway_l4_bytes_out_total{protocol="TCP",route="TCPRoute/t/r",backend="t/b:80"} 12`)
	})
}

// A UDP datagram for a route whose backend has no ready endpoints is dropped
// and counted; no session is created.
func TestUDPRouteNoReadyEndpointsDropsAndCounts(t *testing.T) {
	res := m{gwKeyT + "gw": l4Gateway("UDP", 9013), udpKeyT + "u": l4Route("", 0, ref("idle", 1))}
	s := startServer(t, snapRes(res, map[string]any{"idle": m{"endpoints": []any{}}}, nil), func(o *Options) { o.PortMap[9013] = 0 })
	raddr, _ := net.ResolveUDPAddr("udp", s.Addr(9013))
	c, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte("ping"))
	waitFor(t, "UDP failure metric", func() bool {
		return strings.Contains(l4Metrics(s), `setura_gateway_l4_failures_total{protocol="UDP",route="UDPRoute/t/u",backend="t/idle:80"}`)
	})
	if !strings.Contains(l4Metrics(s), "setura_gateway_udp_sessions_open 0") {
		t.Errorf("a refused datagram must not open a session:\n%s", l4Metrics(s))
	}
	c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if n, err := c.Read(make([]byte, 8)); err == nil {
		t.Errorf("no reply expected, got %d bytes", n)
	}
}

// A UDPRoute whose only backend reference is invalid is counted with an
// empty backend.
func TestUDPRouteInvalidBackendCountsFailure(t *testing.T) {
	res := m{gwKeyT + "gw": l4Gateway("UDP", 9014), udpKeyT + "u": l4Route("", 0, ref("nosuch", 1))}
	s := startServer(t, snapRes(res, nil, nil), func(o *Options) { o.PortMap[9014] = 0 })
	raddr, _ := net.ResolveUDPAddr("udp", s.Addr(9014))
	c, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte("ping"))
	waitFor(t, "UDP failure metric", func() bool {
		return strings.Contains(l4Metrics(s), `setura_gateway_l4_failures_total{protocol="UDP",route="UDPRoute/t/u",backend=""}`)
	})
}

// A UDP port with no route at all drops datagrams quietly.
func TestUDPListenerWithoutRouteDrops(t *testing.T) {
	res := m{gwKeyT + "gw": l4Gateway("UDP", 9015)}
	s := startServer(t, snapRes(res, nil, nil), func(o *Options) { o.PortMap[9015] = 0 })
	raddr, _ := net.ResolveUDPAddr("udp", s.Addr(9015))
	c, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte("ping"))
	c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if n, err := c.Read(make([]byte, 8)); err == nil {
		t.Fatalf("no reply expected, got %d bytes", n)
	}
	if !strings.Contains(l4Metrics(s), "setura_gateway_udp_sessions_open 0") {
		t.Error("no session may exist")
	}
}
