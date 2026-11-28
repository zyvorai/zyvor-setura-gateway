package gateway

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// connectOnly turns ejection off, so a dead endpoint stays in the rotation and
// every request drawn for it exercises the retry.
func connectOnly(retries int) func(*Options) {
	return func(o *Options) {
		o.Resilience.OutlierFailures = -1
		o.Resilience.ConnectRetries = retries
	}
}

func postMany(t *testing.T, s *Server, host, body string, n int) map[int]int {
	t.Helper()
	out := map[int]int{}
	for range n {
		r := req(t, client(s.Addr(8080), nil), "http", "POST", host, "/", body)
		if r.Status == 200 && r.Echo.Body != body {
			t.Fatalf("the body arrived changed: %d bytes, want %d", len(r.Echo.Body), len(body))
		}
		out[r.Status]++
	}
	return out
}

func TestConnectRetryMovesToAnotherEndpoint(t *testing.T) {
	up := newUpstream(t, "live")
	be := map[string]any{"b": []any{up.addr(), deadAddr(t)}, "alldead": []any{deadAddr(t), deadAddr(t)}, "one": deadAddr(t)}
	attempts0 := rule("/", ref("b", 1))
	attempts0["retry"] = m{"attempts": 0}
	routes := map[string]m{
		"r": route("on.test", rule("/", ref("b", 1))), "own": route("own.test", attempts0),
		"dead": route("dead.test", rule("/", ref("alldead", 1))), "one": route("one.test", rule("/", ref("one", 1))),
	}
	raw := snap(httpGateway(""), routes, be)
	s := startServer(t, raw, connectOnly(0)) // 0 is the default: one retry

	// POST is safe to move: nothing was sent. A body too large to be buffered
	// for ordinary retries arrives intact.
	for _, body := range []string{"x", strings.Repeat("y", 200<<10)} {
		if got := postMany(t, s, "on.test", body, 20); got[200] != 20 {
			t.Errorf("body of %d bytes: %v, want only 200", len(body), got)
		}
	}
	metric := func(backend string) int {
		_, v, ok := strings.Cut(metricsOf(s), `setura_gateway_connect_retries_total{backend="t/`+backend+`:80"} `)
		if !ok {
			return 0
		}
		n, _ := strconv.Atoi(strings.SplitN(v, "\n", 2)[0])
		return n
	}
	if n := metric("b"); n < 10 || n > 40 {
		t.Errorf("connect retries counted: %d", n)
	}
	// A rule's own retry block is followed instead, here with no attempts.
	if got := postMany(t, s, "own.test", "x", 20); got[502] == 0 || got[200] == 0 {
		t.Errorf("rule with retry attempts 0: %v, want some 502", got)
	}
	// With nothing alive there is one more dial per request, then the error.
	if got := postMany(t, s, "dead.test", "x", 10); got[502] != 10 {
		t.Errorf("all endpoints dead: %v", got)
	}
	if n := metric("alldead"); n != 10 {
		t.Errorf("all dead: %d retries for 10 requests", n)
	}
	if got := postMany(t, s, "one.test", "x", 3); got[502] != 3 || metric("one") != 0 {
		t.Errorf("single endpoint: %v, %d retries", got, metric("one"))
	}

	off := startServer(t, raw, connectOnly(-1))
	if got := postMany(t, off, "on.test", "x", 20); got[502] == 0 {
		t.Errorf("--connect-retries 0: %v, want some 502", got)
	}
}

// Once a request may have reached an upstream it is not sent again.
func TestConnectRetryNeverResendsADeliveredRequest(t *testing.T) {
	var hits atomic.Int32
	slam := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		io.Copy(io.Discard, r.Body)
		c, _, _ := w.(http.Hijacker).Hijack()
		c.Close()
	}))
	defer slam.Close()
	addr := strings.TrimPrefix(slam.URL, "http://")
	other := httptest.NewServer(slam.Config.Handler)
	defer other.Close()
	be := map[string]any{"b": []any{addr, strings.TrimPrefix(other.URL, "http://")}}
	s := startServer(t, snap(httpGateway(""), map[string]m{"r": route("", rule("/", ref("b", 1)))}, be), connectOnly(5))
	if got := postMany(t, s, "any.test", "x", 4); got[502] != 4 {
		t.Errorf("statuses %v", got)
	}
	if n := hits.Load(); n != 4 {
		t.Errorf("upstreams saw %d requests for 4", n)
	}
}

func TestConnectRetryGRPC(t *testing.T) {
	live := newGRPCBackend(t, "live")
	be := map[string]any{"b": []any{live.addr(), deadAddr(t)}}
	raw := grpcSnap(grpcGateway(), map[string]m{grpcKeyT + "r": grpcRoute("web.test", grule(nil, gref("b", 1)))}, be, nil)
	s := startServer(t, raw, func(o *Options) { connectOnly(0)(o); o.PortMap = map[int]int{8080: 0} })
	c := h2cClient(s.Addr(8080))
	for range 12 {
		got := grpcCall(t, c, "http", "web.test", "/pkg.Svc/Do", []string{"hi"})
		if got.Status != "0" || len(got.Msgs) != 1 || got.Msgs[0] != "live:hi" {
			t.Fatalf("call: %+v", got)
		}
	}
}

func TestConnectRetrySettings(t *testing.T) {
	be := map[string]any{"b": "127.0.0.1:1"}
	block := func(v any) []byte {
		var doc m
		jsonUnmarshal(string(snap(httpGateway(""), map[string]m{"r": route("", rule("/", ref("b", 1)))}, be)), &doc)
		doc["resilience"] = m{"connectRetries": v}
		return mustJSON(doc)
	}
	for value, want := range map[int]int{0: -1, 3: 3} {
		s := startServer(t, block(value), nil)
		if got := s.res.opt().ConnectRetries; got != want {
			t.Errorf("connectRetries %d: effective %d, want %d", value, got, want)
		}
	}
	cfg, err := ParseConfig(block(9), t.TempDir())
	if err == nil {
		err = New(Options{Admin: "off"}).Apply(&Loaded{Config: cfg, Hash: "h"})
	}
	if err == nil || !strings.Contains(err.Error(), "connectRetries") {
		t.Errorf("connectRetries 9: %v", err)
	}
}

// A backend may end a call while the client is still sending. The transport then
// closes the request body to stop its writer, and the guard must pass that on, or
// the client never gets the status.
func TestConnectRetryBackendEndsStreamEarly(t *testing.T) {
	refuse := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.ReadFull(r.Body, make([]byte, 5)) // the first frame header, then no more
		w.Header().Set("Content-Type", "application/grpc")
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		w.Header().Set(http.TrailerPrefix+"Grpc-Status", "9")
	}))
	var p http.Protocols
	p.SetHTTP1(true)
	p.SetUnencryptedHTTP2(true)
	refuse.Config.Protocols = &p
	refuse.Start()
	defer refuse.Close()
	addr := strings.TrimPrefix(refuse.URL, "http://")
	// Two live endpoints: the guard is only used when there is somewhere to go.
	be := map[string]any{"b": []any{addr, "localhost" + addr[strings.LastIndex(addr, ":"):]}}
	raw := grpcSnap(grpcGateway(), map[string]m{grpcKeyT + "r": grpcRoute("web.test", grule(nil, gref("b", 1)))}, be, nil)
	s := startServer(t, raw, func(o *Options) { connectOnly(1)(o); o.PortMap = map[int]int{8080: 0} })
	pr, pw := io.Pipe()
	defer pw.Close()
	go pw.Write(grpcFrame("first")) // and the stream stays open
	done := make(chan string, 1)
	go func() {
		resp, err := grpcRequest(h2cClient(s.Addr(8080)), "http", "web.test", "/pkg.Svc/Do", pr)
		if err != nil {
			done <- err.Error()
			return
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		done <- resp.Trailer.Get("Grpc-Status") + resp.Header.Get("Grpc-Status")
	}()
	select {
	case got := <-done:
		if got != "9" {
			t.Errorf("grpc-status %q, want 9", got)
		}
	case <-time.After(3 * time.Second):
		pw.CloseWithError(io.ErrUnexpectedEOF)
		t.Error("the status never reached a client that was still sending: " + <-done)
	}
}
