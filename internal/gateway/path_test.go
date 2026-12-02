package gateway

import (
	"bufio"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// plainRequest sends raw bytes to a listener and returns the response status line
// and the backend echo. A dropped connection or a timeout fails the test: every
// hostile path must get a deterministic answer.
func plainRequest(t *testing.T, addr, payload string) (status int, body string) {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write([]byte(payload)); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatalf("%q: no response (connection dropped or timed out): %v", payload, err)
	}
	defer resp.Body.Close()
	var sb strings.Builder
	buf := make([]byte, 4096)
	for {
		n, err := resp.Body.Read(buf)
		sb.Write(buf[:n])
		if err != nil {
			break
		}
	}
	return resp.StatusCode, sb.String()
}

func TestPathNormalisationHostile(t *testing.T) {
	be, ups := upstreams(t, "a")
	rewrite := filtered(match(rule("", ref("a", 1)), m{"path": m{"type": "PathPrefix", "value": "/rw"}}),
		m{"type": "URLRewrite", "urlRewrite": m{"path": m{"type": "ReplacePrefixMatch", "replacePrefixMatch": "/"}}})
	routes := map[string]m{"r": route("a.test", rule("/checkout", ref("a", 1)), rewrite)}
	raw := snap(httpGateway(""), routes, be)
	// The same options the command line defaults to.
	srv := startServer(t, raw, func(o *Options) {
		o.Path = PathOptions{Normalize: true, MergeSlashes: true, RejectEscapedSlashes: true}
	})
	addr := srv.Addr(8080)

	for _, c := range []struct {
		name, target string
		status       int
		path, query  string // what the backend must have received (status 200 only)
	}{
		{"plain", "/checkout", 200, "/checkout", ""},
		{"trailing slash kept", "/checkout/", 200, "/checkout/", ""},
		{"dot segment", "/checkout/./x", 200, "/checkout/x", ""},
		{"dot dot stays below root", "/checkout/a/../x", 200, "/checkout/x", ""},
		{"dot dot leaves the route", "/checkout/../admin", 404, "", ""},
		{"encoded dot dot", "/checkout/%2e%2e/admin", 404, "", ""},
		{"mixed case encoded dots", "/checkout/%2E%2e/x/%2e/y", 404, "", ""},
		{"encoded dot segment", "/checkout/%2e/x", 200, "/checkout/x", ""},
		{"encoded dot dot inside route", "/checkout/a/%2e%2e/x", 200, "/checkout/x", ""},
		{"trailing dot dot", "/checkout/a/..", 200, "/checkout/", ""},
		{"double slash", "//checkout", 200, "/checkout", ""},
		{"double slash inside", "/checkout//x///y", 200, "/checkout/x/y", ""},
		{"double slash and dots", "/checkout//./x", 200, "/checkout/x", ""},
		{"query preserved", "/checkout/a/../x?a=1&b=%2e%2e", 200, "/checkout/x", "a=1&b=%2e%2e"},
		{"query dots untouched", "/checkout?p=/../..", 200, "/checkout", "p=/../.."},
		{"above root", "/../checkout", 400, "", ""},
		{"above root deep", "/checkout/../../x", 400, "", ""},
		{"above root encoded", "/%2e%2e/%2e%2e/etc/passwd", 400, "", ""},
		{"escaped slash", "/checkout/a%2Fb", 400, "", ""},
		{"escaped slash lower", "/checkout/a%2fb", 400, "", ""},
		{"escaped backslash", "/checkout/a%5Cb", 400, "", ""},
		{"escaped slash hiding a dot dot", "/checkout/%2e%2e%2fadmin", 400, "", ""},
		{"NUL byte", "/checkout/%00x", 400, "", ""},
		{"rewrite plain", "/rw/x", 200, "/x", ""},
		{"rewrite dot dot inside", "/rw/a/../x", 200, "/x", ""},
		{"rewrite above the route", "/rw/../checkout/y", 200, "/checkout/y", ""},
		{"rewrite above root", "/rw/../../etc/passwd", 400, "", ""},
		{"rewrite encoded above root", "/rw/%2e%2e/%2e%2e/etc/passwd", 400, "", ""},
		{"rewrite double slash", "/rw//x", 200, "/x", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			before := len(ups["a"].seen())
			st, body := plainRequest(t, addr, "GET "+c.target+" HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n")
			if st != c.status {
				t.Fatalf("GET %s: status %d, want %d (%s)", c.target, st, c.status, strings.TrimSpace(body))
			}
			seen := ups["a"].seen()
			if c.status != 200 {
				if len(seen) != before {
					t.Fatalf("GET %s: a refused path reached the backend: %v", c.target, seen[before:])
				}
				return
			}
			if len(seen) != before+1 {
				t.Fatalf("GET %s: backend saw %d new requests", c.target, len(seen)-before)
			}
			got := seen[len(seen)-1]
			if got.Path != c.path || got.Query != c.query {
				t.Errorf("GET %s: backend received %q?%q, want %q?%q", c.target, got.Path, got.Query, c.path, c.query)
			}
		})
	}

	// With the options off a path is routed as sent, as before.
	off := startServer(t, raw, nil)
	if st, _ := plainRequest(t, off.Addr(8080), "GET /checkout/../admin HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n"); st != 200 {
		t.Errorf("options off: status %d, want 200 (matched as sent)", st)
	}
}
