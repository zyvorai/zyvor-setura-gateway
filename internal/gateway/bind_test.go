package gateway

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A listener port another process holds must stop a file-driven gateway with an
// error naming the address, not leave it serving without the port.
func TestRunFailsWhenListenerPortIsBusy(t *testing.T) {
	held, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	port := held.Addr().(*net.TCPAddr).Port
	be, _ := upstreams(t, "a")
	raw := snap(httpGateway(""), map[string]m{"r": route("a.test", rule("/", ref("a", 1)))}, be)
	path := filepath.Join(t.TempDir(), "snap.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	s := New(Options{PortMap: map[int]int{8080: port}, Bind: "127.0.0.1", Admin: "off", Rand: seededRand(1)})
	done := make(chan error, 1)
	go func() { done <- s.Run(context.Background(), FileSource{Path: path}, time.Hour) }()
	select {
	case err := <-done:
		want := "cannot listen on 127.0.0.1:" + strconv.Itoa(port)
		if err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "address already in use") {
			t.Fatalf("Run error = %v, want it to contain %q and the bind error", err, want)
		}
	case <-time.After(5 * time.Second):
		s.Close()
		t.Fatal("Run kept running with a busy listener port")
	}
}

// A request line shorter than any valid one, a TLS ClientHello and the like get a
// 400 at once instead of waiting for the header timeout.
func TestPlainPortAnswers400ToGarbage(t *testing.T) {
	be, _ := upstreams(t, "a")
	raw := snap(httpGateway(""), map[string]m{"r": route("a.test", rule("/", ref("a", 1)))}, be)
	srv := startServer(t, raw, nil)
	addr := srv.Addr(8080)
	hello := "\x16\x03\x01\x00\xa5\x01\x00\x00\xa1\x03\x03" + strings.Repeat("\x00", 40)
	for name, payload := range map[string]string{
		"garbage line":     "GARBAGE\r\n\r\n",
		"bare newline":     "\n\n",
		"tls client hello": hello,
		"nul bytes":        "\x00\x00\x00\x00",
	} {
		t.Run(name, func(t *testing.T) {
			start := time.Now()
			st, _ := plainRequest(t, addr, payload)
			if st != 400 {
				t.Fatalf("status %d, want 400", st)
			}
			if time.Since(start) > 2*time.Second {
				t.Fatalf("took %s", time.Since(start))
			}
		})
	}
	// Valid traffic is untouched: HTTP/1.1, a request split over writes, and h2c.
	if r := get(t, srv, "a.test", "/x"); r.Status != 200 {
		t.Errorf("plain request: %d", r.Status)
	}
	if rq, err := http.NewRequest("GET", "http://a.test/x", nil); err != nil {
		t.Fatal(err)
	} else if resp, err := h2cClient(addr).Do(rq); err != nil || resp.StatusCode != 200 || resp.ProtoMajor != 2 {
		t.Errorf("h2c request: %v %+v", err, resp)
	}
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	c.Write([]byte("GE"))
	time.Sleep(50 * time.Millisecond)
	c.Write([]byte("T /x HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n"))
	buf := make([]byte, 64)
	n, _ := c.Read(buf)
	if !strings.HasPrefix(string(buf[:n]), "HTTP/1.1 200") {
		t.Errorf("split request: %q", buf[:n])
	}
}
