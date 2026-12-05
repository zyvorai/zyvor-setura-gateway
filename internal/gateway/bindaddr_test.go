package gateway

import (
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestGatewayBindAddr(t *testing.T) {
	ip := func(v string) GatewayAddress { return GatewayAddress{"IPAddress", v} }
	for _, tc := range []struct {
		name    string
		addrs   []GatewayAddress
		want    string
		wantErr string
	}{
		{"none", nil, "", ""},
		{"ipv4", []GatewayAddress{ip("10.0.0.5")}, "10.0.0.5", ""},
		{"ipv6", []GatewayAddress{ip("2001:db8::5")}, "2001:db8::5", ""},
		{"loopback v6", []GatewayAddress{ip("::1")}, "::1", ""},
		{"untyped means IPAddress", []GatewayAddress{{"", "10.0.0.5"}}, "10.0.0.5", ""},
		{"empty value asks for any", []GatewayAddress{ip("")}, "", ""},
		{"hostname is reported, not bound", []GatewayAddress{{"Hostname", "gw.example.com"}}, "", ""},
		{"hostname beside an IP", []GatewayAddress{{"Hostname", "gw.example.com"}, ip("10.0.0.5")}, "10.0.0.5", ""},
		{"NamedAddress", []GatewayAddress{{"NamedAddress", "pool-a"}}, "", "NamedAddress"},
		{"not an IP", []GatewayAddress{ip("not-an-ip")}, "", "not an IP address"},
		{"hostname as IPAddress", []GatewayAddress{ip("gw.example.com")}, "", "not an IP address"},
		{"two IPs are reported only", []GatewayAddress{ip("10.0.0.5"), ip("2001:db8::5")}, "", ""},
		{"unsupported after a valid one", []GatewayAddress{ip("10.0.0.5"), {"Bogus", "x"}}, "", "Bogus"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := (&Gateway{Addresses: tc.addrs}).BindAddr()
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err %v, want one containing %q", err, tc.wantErr)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("got %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}

func addrGateway(proto string, port int, addrs ...m) m {
	g := l4Gateway(proto, port)
	if len(addrs) > 0 {
		g["addresses"] = toList(addrs)
	}
	return g
}

func ipAddr(v string) m { return m{"type": "IPAddress", "value": v} }

func l4RouteTo(gw string, backend m) m {
	return m{"parentRefs": l{m{"name": gw}}, "rules": l{m{"backendRefs": l{backend}}}}
}

func hostOfAddr(t *testing.T, addr string) string {
	t.Helper()
	h, _, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// listenerCond returns a condition of the first listener of a Gateway.
func listenerCond(s *Server, gw, typ string) Condition {
	ls := s.Status().Gateways[gw].Listeners
	if len(ls) == 0 {
		return Condition{}
	}
	return cond(ls[0].Conditions, typ)
}

func need127_2(t *testing.T) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.2:0")
	if err != nil {
		t.Skipf("no 127.0.0.2 on this host: %v", err)
	}
	_ = ln.Close()
}

// Unsupported addresses are refused on the Gateway with the spec's reasons and
// its listeners are not served.
func TestGatewayAddressRejected(t *testing.T) {
	for _, tc := range []struct {
		name  string
		addrs []m
		msg   string
	}{
		{"named", []m{{"type": "NamedAddress", "value": "pool"}}, "NamedAddress"},
		{"garbage", []m{ipAddr("300.1.1.1")}, "not an IP address"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := m{gwKeyT + "gw": addrGateway("TCP", 9200, tc.addrs...)}
			s := startServer(t, snapRes(res, nil, nil), func(o *Options) { o.PortMap[9200] = 0 })
			gs := s.Status().Gateways["t/gw"]
			if c := cond(gs.Conditions, "Accepted"); c.Status != "False" || c.Reason != "UnsupportedAddress" || !strings.Contains(c.Message, tc.msg) {
				t.Errorf("Accepted %+v", c)
			}
			if c := cond(gs.Conditions, "Programmed"); c.Status != "False" || c.Reason != "AddressNotUsable" {
				t.Errorf("Programmed %+v", c)
			}
			if c := listenerCond(s, "t/gw", "Programmed"); c.Status != "False" {
				t.Errorf("listener Programmed %+v", c)
			}
			if a := s.Addr(9200); a != "" {
				t.Errorf("listener bound %s despite the unsupported address", a)
			}
		})
	}
}

// An address this host does not own cannot be bound: the listener reports
// PortUnavailable and the Gateway AddressNotAssigned.
func TestGatewayAddressNotAssigned(t *testing.T) {
	res := m{gwKeyT + "gw": addrGateway("TCP", 9201, ipAddr("192.0.2.77"))} // TEST-NET-1
	s := startServer(t, snapRes(res, nil, nil), func(o *Options) { o.PortMap[9201] = 0 })
	if c := listenerCond(s, "t/gw", "Programmed"); c.Status != "False" || c.Reason != "PortUnavailable" {
		t.Errorf("listener Programmed %+v", c)
	}
	if c := cond(s.Status().Gateways["t/gw"].Conditions, "Programmed"); c.Status != "False" || c.Reason != "AddressNotAssigned" {
		t.Errorf("Gateway Programmed %+v", c)
	}
}

func echoRoundTrip(t *testing.T, addr, want string) {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_, _ = io.WriteString(c, "hi")
	_ = c.(*net.TCPConn).CloseWrite()
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	got, err := io.ReadAll(c)
	if err != nil || string(got) != want+":hi" {
		t.Fatalf("reply %q %v, want %q", got, err, want+":hi")
	}
}

// Two Gateways on one host bind different loopback addresses, and a Gateway
// without spec.addresses keeps --bind. The 127.0.0.2 half needs a host that
// routes all of 127/8 to loopback (Linux does, macOS does not).
func TestGatewayAddressBindsPerGateway(t *testing.T) {
	need127_2(t)
	a, b := tcpBackend(t, "A"), tcpBackend(t, "B")
	res := m{
		gwKeyT + "plain": l4Gateway("TCP", 9202), // default bind
		gwKeyT + "alt":   addrGateway("TCP", 9203, ipAddr("127.0.0.2")),
		tcpKeyT + "ra":   l4RouteTo("plain", ref("a", 1)),
		tcpKeyT + "rb":   l4RouteTo("alt", ref("b", 1)),
	}
	s := startServer(t, snapRes(res, map[string]any{"a": a, "b": b}, nil), func(o *Options) {
		o.PortMap[9202], o.PortMap[9203] = 0, 0
	})
	if h := hostOfAddr(t, s.Addr(9202)); h != "127.0.0.1" {
		t.Errorf("default listener on %s, want --bind 127.0.0.1", h)
	}
	if h := hostOfAddr(t, s.Addr(9203)); h != "127.0.0.2" {
		t.Errorf("addressed listener on %s, want 127.0.0.2", h)
	}
	echoRoundTrip(t, s.Addr(9202), "A")
	echoRoundTrip(t, s.Addr(9203), "B")
	// 127.0.0.1 must not reach the 127.0.0.2 listener.
	_, port, _ := net.SplitHostPort(s.Addr(9203))
	// The port is ephemeral, so something else may hold it on 127.0.0.1: what must
	// not happen is that backend B answers there.
	if c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", port), time.Second); err == nil {
		defer func() { _ = c.Close() }()
		_, _ = io.WriteString(c, "hi")
		_ = c.(*net.TCPConn).CloseWrite()
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		if got, _ := io.ReadAll(c); string(got) == "B:hi" {
			t.Errorf("127.0.0.1:%s reaches the listener that is bound to 127.0.0.2", port)
		}
	}
}

// The Gateway address is IPv6, for TCP and UDP, while --bind stays IPv4.
func TestGatewayAddressIPv6TCPAndUDP(t *testing.T) {
	needIPv6(t)
	be := tcpBackend6(t, "V6")
	back, err := net.ListenPacket("udp", "[::1]:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = back.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := back.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = back.WriteTo(append([]byte("echo:"), buf[:n]...), from)
		}
	}()
	res := m{
		gwKeyT + "tg":  addrGateway("TCP", 9204, ipAddr("::1")),
		gwKeyT + "ug":  addrGateway("UDP", 9205, ipAddr("::1")),
		tcpKeyT + "rt": l4RouteTo("tg", ref("a", 1)),
		udpKeyT + "ru": l4RouteTo("ug", ref("u", 1)),
	}
	s := startServer(t, snapRes(res, map[string]any{"a": be, "u": back.LocalAddr().String()}, nil), func(o *Options) {
		o.PortMap[9204], o.PortMap[9205] = 0, 0 // o.Bind stays 127.0.0.1
	})
	for _, p := range []int{9204, 9205} {
		if h := hostOfAddr(t, s.Addr(p)); h != "::1" {
			t.Fatalf("port %d on %s, want ::1", p, h)
		}
	}
	echoRoundTrip(t, s.Addr(9204), "V6")
	raddr, err := net.ResolveUDPAddr("udp", s.Addr(9205))
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = c.Write([]byte("ping"))
	buf := make([]byte, 64)
	if n, err := c.Read(buf); err != nil || string(buf[:n]) != "echo:ping" {
		t.Fatalf("udp reply %q %v", buf[:n], err)
	}
}

// Two Gateways cannot claim one port on different addresses: the later one is
// Conflicted instead of silently bound elsewhere.
func TestGatewayAddressPortConflict(t *testing.T) {
	res := m{
		gwKeyT + "a": addrGateway("TCP", 9206, ipAddr("127.0.0.1")),
		gwKeyT + "b": addrGateway("TCP", 9206, ipAddr("::1")),
	}
	s := startServer(t, snapRes(res, nil, nil), func(o *Options) { o.PortMap[9206] = 0 })
	if c := listenerCond(s, "t/b", "Conflicted"); c.Status != "True" || c.Reason != "AddressConflict" {
		t.Errorf("t/b Conflicted %+v", c)
	}
	if c := listenerCond(s, "t/a", "Conflicted"); c.Status != "False" {
		t.Errorf("t/a Conflicted %+v", c)
	}
}

// Changing spec.addresses rebinds the port.
func TestGatewayAddressChangeRebinds(t *testing.T) {
	need127_2(t)
	s := startServer(t, snapRes(m{gwKeyT + "gw": addrGateway("TCP", 9207)}, nil, nil), func(o *Options) { o.PortMap[9207] = 0 })
	if h := hostOfAddr(t, s.Addr(9207)); h != "127.0.0.1" {
		t.Fatalf("before: %s", h)
	}
	cfg, err := ParseConfig(snapRes(m{gwKeyT + "gw": addrGateway("TCP", 9207, ipAddr("127.0.0.2"))}, nil, nil), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Apply(&Loaded{Config: cfg, Hash: "h2"}); err != nil {
		t.Fatal(err)
	}
	if h := hostOfAddr(t, s.Addr(9207)); h != "127.0.0.2" {
		t.Fatalf("after: %s", h)
	}
}
