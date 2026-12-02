package gateway

import (
	"io"
	"net"
	"os"
	"testing"
	"time"
)

// skipIPv6 skips the test, or fails it when SETURA_REQUIRE_IPV6=1. CI sets the
// variable (make test-ipv6) so a runner without IPv6 cannot make these tests
// pass by skipping. Locally the default is unchanged: skip.
func skipIPv6(t *testing.T, format string, args ...any) {
	t.Helper()
	if os.Getenv("SETURA_REQUIRE_IPV6") == "1" {
		t.Fatalf("SETURA_REQUIRE_IPV6=1 but the test would skip: "+format, args...)
	}
	t.Skipf(format, args...)
}

// needIPv6 skips the test where the host has no IPv6 loopback (some CI
// containers and sandboxes).
func needIPv6(t *testing.T) {
	t.Helper()
	ln, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		skipIPv6(t, "no IPv6 loopback: %v", err)
	}
	ln.Close()
}

// tcpBackend6 is tcpBackend on the IPv6 loopback.
func tcpBackend6(t *testing.T, name string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				io.WriteString(c, name+":")
				io.Copy(c, c)
			}()
		}
	}()
	return ln.Addr().String()
}

// A TCP listener bound to an IPv6 address relays to an IPv6 backend.
func TestTCPRouteOverIPv6(t *testing.T) {
	needIPv6(t)
	be := tcpBackend6(t, "V6")
	res := m{gwKeyT + "gw": l4Gateway("TCP", 9100), tcpKeyT + "r": l4Route("", 0, ref("a", 1))}
	s := startServer(t, snapRes(res, map[string]any{"a": be}, nil), func(o *Options) {
		o.Bind = "::1"
		o.PortMap[9100] = 0
	})
	addr := s.Addr(9100)
	if host, _, err := net.SplitHostPort(addr); err != nil || host != "::1" {
		t.Fatalf("listener address %q, want an IPv6 loopback", addr)
	}
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	io.WriteString(c, "hello")
	c.(*net.TCPConn).CloseWrite()
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	got, err := io.ReadAll(c)
	if err != nil || string(got) != "V6:hello" {
		t.Fatalf("reply %q %v", got, err)
	}
}

// A UDP listener bound to an IPv6 address relays to an IPv6 backend, keeping
// one session per client address.
func TestUDPRouteOverIPv6(t *testing.T) {
	needIPv6(t)
	back, err := net.ListenPacket("udp", "[::1]:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { back.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := back.ReadFrom(buf)
			if err != nil {
				return
			}
			back.WriteTo(append([]byte("echo:"), buf[:n]...), from)
		}
	}()
	res := m{gwKeyT + "gw": l4Gateway("UDP", 9101), udpKeyT + "u": l4Route("", 0, ref("dns", 1))}
	s := startServer(t, snapRes(res, map[string]any{"dns": back.LocalAddr().String()}, nil), func(o *Options) {
		o.Bind = "::1"
		o.PortMap[9101] = 0
	})
	raddr, err := net.ResolveUDPAddr("udp", s.Addr(9101))
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	n, err := c.Read(buf)
	if err != nil || string(buf[:n]) != "echo:ping" {
		t.Fatalf("reply %q %v", buf[:n], err)
	}
}

// Bound to the IPv6 wildcard, a TCP listener answers IPv4 and IPv6 clients
// (dual stack), where the host allows it.
func TestTCPRouteDualStackWildcard(t *testing.T) {
	needIPv6(t)
	be := tcpBackend(t, "DS")
	res := m{gwKeyT + "gw": l4Gateway("TCP", 9102), tcpKeyT + "r": l4Route("", 0, ref("a", 1))}
	s := startServer(t, snapRes(res, map[string]any{"a": be}, nil), func(o *Options) {
		o.Bind = "::"
		o.PortMap[9102] = 0
	})
	_, port, err := net.SplitHostPort(s.Addr(9102))
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"127.0.0.1", "::1"} {
		c, err := net.DialTimeout("tcp", net.JoinHostPort(host, port), 3*time.Second)
		if err != nil {
			skipIPv6(t, "wildcard listener does not answer %s on this host (IPV6_V6ONLY?): %v", host, err)
		}
		io.WriteString(c, "x")
		c.(*net.TCPConn).CloseWrite()
		c.SetReadDeadline(time.Now().Add(3 * time.Second))
		got, err := io.ReadAll(c)
		c.Close()
		if err != nil || string(got) != "DS:x" {
			t.Fatalf("client %s: reply %q %v", host, got, err)
		}
	}
}
