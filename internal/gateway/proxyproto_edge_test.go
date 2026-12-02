package gateway

import (
	"net"
	"net/http"
	"strings"
	"testing"
)

func ppV2Header(cmd, fam byte, body []byte) []byte {
	b := append([]byte(ppV2Sig), cmd, fam, byte(len(body)>>8), byte(len(body)))
	return append(b, body...)
}

func TestProxyProtocolMalformedHeaders(t *testing.T) {
	v6 := make([]byte, 36)
	copy(v6[0:16], net.ParseIP("2001:db8::1").To16())
	copy(v6[16:32], net.ParseIP("2001:db8::2").To16())
	v6[32], v6[33] = 0x1f, 0x90 // 8080
	v6[34], v6[35] = 0x01, 0xbb // 443

	good, err := parseHeader(t, ppV2Header(0x21, 0x21, v6))
	if err != nil || good.src.String() != "[2001:db8::1]:8080" || good.dst.String() != "[2001:db8::2]:443" {
		t.Fatalf("v2 IPv6 (TCP over AF_INET6): %v %v", good, err)
	}
	// UDP over IPv6 carries the same address block.
	if h, err := parseHeader(t, ppV2Header(0x21, 0x22, v6)); err != nil || h.src.String() != "[2001:db8::1]:8080" {
		t.Fatalf("v2 IPv6 datagram: %v %v", h, err)
	}

	for _, c := range []struct {
		name, wantErr string
		raw           []byte
	}{
		{"v1 only the keyword", "malformed", []byte("PROXY\r\n")},
		{"v1 unsupported protocol", "unsupported protocol", []byte("PROXY UDP4 192.0.2.1 10.0.0.9 1 2\r\n")},
		{"v1 missing fields", "want PROXY TCPx", []byte("PROXY TCP4 192.0.2.1 10.0.0.9 1\r\n")},
		{"v1 destination family mismatch", "bad address", []byte("PROXY TCP6 2001:db8::1 10.0.0.9 1 2\r\n")},
		{"v1 not an address", "bad address", []byte("PROXY TCP4 nonsense 10.0.0.9 1 2\r\n")},
		{"v1 truncated", "EOF", []byte("PROXY TCP4 192.0.2.1 10.0")},
		{"v2 short IPv6 block", "short IPv6", ppV2Header(0x21, 0x21, v6[:20])},
		{"v2 unknown command", "unknown command", ppV2Header(0x22, 0x11, make([]byte, 12))},
		{"v2 header cut", "EOF", append([]byte(ppV2Sig), 0x21)},
	} {
		if _, err := parseHeader(t, c.raw); err == nil || !strings.Contains(err.Error(), c.wantErr) {
			t.Errorf("%s: error %v, want %q", c.name, err, c.wantErr)
		}
	}

	// AF_UNIX and AF_UNSPEC carry no usable address: the transport addresses stay.
	for _, fam := range []byte{0x00, 0x31} {
		h, err := parseHeader(t, ppV2Header(0x21, fam, make([]byte, 216)))
		if err != nil || h.src != nil || h.dst != nil {
			t.Errorf("family %#x: %v %v", fam, h, err)
		}
	}
}

type closeWriter struct {
	net.Conn
	closedWrite, closed bool
}

func (c *closeWriter) CloseWrite() error { c.closedWrite = true; return nil }
func (c *closeWriter) Close() error      { c.closed = true; return nil }

type plainConn struct {
	net.Conn
	closed bool
}

func (c *plainConn) Close() error { c.closed = true; return nil }

func TestPPConnCloseWriteFallsBackToClose(t *testing.T) {
	cw := &closeWriter{}
	if err := (&ppConn{Conn: cw}).CloseWrite(); err != nil || !cw.closedWrite || cw.closed {
		t.Errorf("a conn with CloseWrite must half-close only: %+v", cw)
	}
	pc := &plainConn{}
	if err := (&ppConn{Conn: pc}).CloseWrite(); err != nil || !pc.closed {
		t.Errorf("a conn without CloseWrite must be closed: %+v", pc)
	}
}

func TestClientIPOfRemoteAddr(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.7:4000":     "192.0.2.7",
		"[2001:db8::7]:4000": "2001:db8::7",
		"[fe80::1%eth0]:1":   "fe80::1%eth0",
		"no-port":            "no-port",
		"":                   "",
	} {
		if got := clientIP(&http.Request{RemoteAddr: in}); got != want {
			t.Errorf("clientIP(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParsePrefixOrAddrBothFamilies(t *testing.T) {
	for in, want := range map[string]string{
		"10.1.2.3":       "10.1.2.3/32",
		"10.1.2.3/24":    "10.1.2.0/24",
		"2001:db8::5":    "2001:db8::5/128",
		"2001:db8::5/32": "2001:db8::/32",
		"fd00::/8":       "fd00::/8",
	} {
		p, err := parsePrefixOrAddr(in)
		if err != nil || p.String() != want {
			t.Errorf("parsePrefixOrAddr(%q) = %v, %v; want %s", in, p, err, want)
		}
	}
	for _, in := range []string{"", "nope", "10.0.0.256", "10.0.0.0/33", "2001:db8::/129", "10.0.0.0/x", "/24"} {
		if _, err := parsePrefixOrAddr(in); err == nil {
			t.Errorf("parsePrefixOrAddr(%q) must fail", in)
		}
	}
}
