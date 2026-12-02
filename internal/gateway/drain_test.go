package gateway

import (
	"bufio"
	"context"
	"flag"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// drainServer runs a file-mode gateway in front of one backend. stop begins the
// shutdown; exited is closed once Run has returned.
func drainServer(t *testing.T, backend http.HandlerFunc, delay, timeout time.Duration) (s *Server, stop func(), exited chan struct{}) {
	t.Helper()
	up := httptest.NewServer(backend)
	t.Cleanup(up.Close)
	path := filepath.Join(t.TempDir(), "cfg.json")
	writeFile(t, path, configFor(map[string]any{"a": strings.TrimPrefix(up.URL, "http://")}, "a"))
	s, cancel, done := startFile(t, path, func(o *Options) { drainOptions(o, delay, timeout) })
	exited = make(chan struct{})
	go func() {
		err := <-done
		close(exited)
		done <- err // for the cleanup of startFile
	}()
	return s, cancel, exited
}

func mustExit(t *testing.T, exited chan struct{}, within time.Duration) {
	t.Helper()
	select {
	case <-exited:
	case <-time.After(within):
		t.Fatalf("the gateway did not exit within %s", within)
	}
}

func drainAdmin(t *testing.T, s *Server, path string) (int, string) {
	t.Helper()
	resp, err := (&http.Client{Timeout: time.Second, Transport: &http.Transport{DisableKeepAlives: true}}).Get("http://" + s.AdminAddr() + path)
	if err != nil {
		t.Fatalf("admin %s: %v", path, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestDrainNotReadyWhileStillServing(t *testing.T) {
	const delay = 700 * time.Millisecond
	s, stop, exited := drainServer(t, func(w http.ResponseWriter, r *http.Request) {}, delay, time.Second)
	addr := s.Addr(8080)
	keep := &http.Client{Timeout: time.Second, Transport: &http.Transport{}}
	defer keep.CloseIdleConnections()
	get := func(c *http.Client) *http.Response {
		t.Helper()
		resp, err := c.Get("http://" + addr + "/")
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp
	}
	if r := get(keep); r.StatusCode != 200 || r.Close {
		t.Fatalf("before shutdown: %d close=%v", r.StatusCode, r.Close)
	}
	if code, _ := drainAdmin(t, s, "/ready"); code != 200 {
		t.Fatalf("ready before shutdown: %d", code)
	}
	start := time.Now()
	stop()
	waitFor(t, "draining", s.Draining)
	if code, body := drainAdmin(t, s, "/ready"); code != 503 || !strings.Contains(body, "shutting down") {
		t.Errorf("/ready while draining: %d %q", code, body)
	}
	if code, _ := drainAdmin(t, s, "/live"); code != 200 {
		t.Errorf("/live while draining: %d", code)
	}
	if code, body := drainAdmin(t, s, "/status"); code != 200 || !strings.Contains(body, `"draining": true`) {
		t.Errorf("/status while draining: %d", code)
	}
	// The listener is still open, answers, and asks the client to move on, on a
	// kept connection and on a new one.
	for _, c := range []*http.Client{keep, {Timeout: time.Second, Transport: &http.Transport{DisableKeepAlives: false}}} {
		if r := get(c); r.StatusCode != 200 || !r.Close {
			t.Errorf("while draining: %d close=%v, want 200 with Connection: close", r.StatusCode, r.Close)
		}
	}
	mustExit(t, exited, 3*time.Second)
	if d := time.Since(start); d < delay {
		t.Errorf("exited after %s, before the %s delay", d, delay)
	}
	if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
		c.Close()
		t.Error("listener still open after exit")
	}
}

func TestDrainSendsGoAwayOnHTTP2(t *testing.T) {
	s, stop, exited := drainServer(t, func(w http.ResponseWriter, r *http.Request) {}, 800*time.Millisecond, time.Second)
	c := h2cClient(s.Addr(8080))
	defer c.CloseIdleConnections()
	reused := func() bool {
		t.Helper()
		var info httptrace.GotConnInfo
		ctx := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) { info = i }})
		rq, _ := http.NewRequestWithContext(ctx, "GET", "http://any.test/", nil)
		resp, err := c.Do(rq)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || resp.ProtoMajor != 2 {
			t.Fatalf("status %d proto %s", resp.StatusCode, resp.Proto)
		}
		return info.Reused
	}
	reused()
	if !reused() {
		t.Fatal("the connection is normally reused")
	}
	stop()
	waitFor(t, "draining", s.Draining)
	reused() // answered, followed by GOAWAY
	time.Sleep(50 * time.Millisecond)
	if reused() {
		t.Error("the connection was reused after the gateway should have sent GOAWAY")
	}
	mustExit(t, exited, 3*time.Second)
}

// An upgraded connection is invisible to http.Server.Shutdown; the gateway
// still waits for it, and cuts it only when the timeout passes.
func TestDrainWaitsForUpgradedConnections(t *testing.T) {
	for name, tc := range map[string]struct {
		finish  bool
		timeout time.Duration
	}{"finishes": {true, 5 * time.Second}, "cut": {false, 300 * time.Millisecond}} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "cfg.json")
			writeFile(t, path, configFor(map[string]any{"a": httpTestUpgrade(t)}, "a"))
			s, stop, done := startFile(t, path, func(o *Options) { drainOptions(o, 0, tc.timeout) })
			c, err := net.Dial("tcp", s.Addr(8080))
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(5 * time.Second))
			io.WriteString(c, "GET / HTTP/1.1\r\nHost: any.test\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n")
			br := bufio.NewReader(c)
			resp, err := http.ReadResponse(br, nil)
			if err != nil || resp.StatusCode != 101 {
				t.Fatalf("upgrade: %v %v", resp, err)
			}
			start := time.Now()
			stop()
			select {
			case <-done:
				t.Fatal("exited with an upgraded connection open")
			case <-time.After(150 * time.Millisecond):
			}
			if tc.finish {
				io.WriteString(c, "still here\n")
				if line, err := br.ReadString('\n'); err != nil || line != "still here\n" {
					t.Errorf("echo during the drain: %q %v", line, err)
				}
				c.Close() // the session ends: nothing is left to wait for
			}
			select {
			case err := <-done:
				done <- err
			case <-time.After(3 * time.Second):
				t.Fatal("did not exit")
			}
			if d := time.Since(start); !tc.finish && d < tc.timeout {
				t.Errorf("cut after %s, before the %s timeout", d, tc.timeout)
			}
		})
	}
}

func TestDrainCutsWhatOutlivesTheTimeout(t *testing.T) {
	release := make(chan struct{})
	started := make(chan struct{})
	s, stop, exited := drainServer(t, func(w http.ResponseWriter, r *http.Request) { close(started); <-release }, 0, 300*time.Millisecond)
	defer close(release)
	errs := make(chan error, 1)
	go func() {
		resp, err := (&http.Client{Timeout: 5 * time.Second}).Get("http://" + s.Addr(8080) + "/")
		if err == nil {
			resp.Body.Close()
		}
		errs <- err
	}()
	<-started
	start := time.Now()
	stop()
	mustExit(t, exited, 3*time.Second)
	if d := time.Since(start); d < 300*time.Millisecond {
		t.Errorf("exited after %s, before the timeout", d)
	}
	select {
	case err := <-errs:
		if err == nil {
			t.Error("a request that outlived the timeout should have been cut")
		}
	case <-time.After(time.Second):
		t.Error("the client of a cut request is still waiting")
	}
}

// While draining, a replica gives up the Lease at once, keeps following the
// cluster and writes no status.
func TestDrainReleasesLeaseAndKeepsFollowingTheCluster(t *testing.T) {
	up1, up2 := newUpstream(t, "u1"), newUpstream(t, "u2")
	api := newFakeAPI(t)
	api.seed(up1.addr())
	ks := leaseKS(api, "old")
	ks.Lease.Duration, ks.Lease.RenewDeadline = 30*time.Second, 20*time.Second // expiry cannot explain the takeover
	s := New(Options{PortMap: map[int]int{8080: 0}, Admin: "off", ShutdownDelay: 1500 * time.Millisecond, ShutdownTimeout: time.Second})
	defer s.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx, ks, 20*time.Millisecond) }()
	waitFor(t, "ready", s.Ready)
	waitFor(t, "old leads", func() bool { // isLeader is also true before the elector starts
		holder, _, _ := api.leaseSpec("setura-system", "setura-gateway")
		return strings.HasPrefix(holder, "old") && ks.elect.Load() != nil && ks.isLeader()
	})
	waitFor(t, "status written", func() bool { return api.get("gateways", "infra", "edge")["status"] != nil })

	cancel()
	waitFor(t, "lease released", func() bool {
		h, _, _ := api.leaseSpec("setura-system", "setura-gateway")
		return h == ""
	})
	api.put("endpointslices", "shop", "orders-abc", m{"metadata": m{"labels": m{"kubernetes.io/service-name": "orders"}},
		"endpoints": l{m{"addresses": l{hostOf(up2.addr())}, "conditions": m{"ready": true}}},
		"ports":     l{m{"name": "http", "port": portOf(up2.addr())}}})
	waitFor(t, "endpoint change applied while draining", func() bool {
		return req(t, client(s.Addr(8080), nil), "http", "GET", "any.test", "/orders", "").Echo.Name == "u2"
	})
	patches := len(api.patchLog())
	api.mu.Lock()
	api.objects["gateways"]["infra/edge"].(m)["status"] = m{} // drift a leader would repair
	api.mu.Unlock()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("did not exit")
	}
	if n := len(api.patchLog()); n != patches {
		t.Errorf("a draining replica wrote status: %v", api.patchLog()[patches:])
	}
}

func TestUDPFlags(t *testing.T) {
	parse := func(args ...string) (Options, error) {
		var f runFlags
		fs := flag.NewFlagSet("run", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		addRunFlags(fs, &f)
		if err := fs.Parse(append([]string{"--access-log=off"}, args...)); err != nil {
			return Options{}, err
		}
		closeLog, err := f.finish(io.Discard, io.Discard, nil)
		if err != nil {
			return Options{}, err
		}
		closeLog()
		return f.opts, nil
	}
	o, err := parse("--udp-max-sessions=500", "--udp-idle-timeout=2m", "--udp-drain-grace=5s")
	if err != nil || o.UDPMax != 500 || o.UDPIdle != 2*time.Minute || o.UDPGrace != 5*time.Second {
		t.Errorf("good flags: %+v %v", o, err)
	}
	if o, err := parse(); err != nil || o.UDPMax != 0 {
		t.Errorf("defaults: %+v %v", o, err)
	}
	for _, bad := range []string{"--udp-max-sessions=-1", "--udp-max-sessions=2000000", "--udp-idle-timeout=-1s", "--udp-drain-grace=-5s"} {
		if _, err := parse(bad); err == nil {
			t.Errorf("%s was accepted", bad)
		}
	}
}

func TestShutdownFlags(t *testing.T) {
	parse := func(kube bool, args ...string) (Options, error) {
		var f runFlags
		fs := flag.NewFlagSet("run", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		addRunFlags(fs, &f)
		if err := fs.Parse(append([]string{"--access-log=off"}, args...)); err != nil {
			return Options{}, err
		}
		closeLog, err := f.finish(io.Discard, io.Discard, nil)
		if err != nil {
			return Options{}, err
		}
		closeLog()
		f.defaultShutdown(kube)
		return f.opts, nil
	}
	for _, tc := range []struct {
		kube           bool
		args           []string
		delay, timeout time.Duration
	}{
		{false, nil, 0, DefaultShutdownTimeout},
		{true, nil, DefaultKubeShutdownDelay, DefaultShutdownTimeout},
		{true, []string{"--shutdown-delay=0s"}, 0, DefaultShutdownTimeout},
		{false, []string{"--shutdown-delay=2s", "--shutdown-timeout=1m"}, 2 * time.Second, time.Minute},
	} {
		o, err := parse(tc.kube, tc.args...)
		if err != nil || o.ShutdownDelay != tc.delay || o.ShutdownTimeout != tc.timeout {
			t.Errorf("kube=%v %v: delay %s timeout %s err %v", tc.kube, tc.args, o.ShutdownDelay, o.ShutdownTimeout, err)
		}
	}
	for _, bad := range []string{"--shutdown-delay=-1s", "--shutdown-delay=soon", "--shutdown-timeout=0s", "--shutdown-timeout=-2s"} {
		if _, err := parse(false, bad); err == nil {
			t.Errorf("%s was accepted", bad)
		}
	}
}

// A replica told to stop while it is taking the Lease must not leave it held in
// its name until it expires.
func TestLeaseReleasedWhenStoppedDuringAcquisition(t *testing.T) {
	api := newFakeAPI(t)
	ks := leaseKS(api, "leaving")
	// The Lease is ours on the server, but the elector never learnt that it leads.
	api.setLease("setura-system", "setura-gateway", "leaving", 30)
	e := newElector(ks, *ks.Lease, func() {})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	e.run(ctx)
	if holder, _, _ := api.leaseSpec("setura-system", "setura-gateway"); holder != "" {
		t.Errorf("lease still held by %q", holder)
	}
	// Someone else's Lease is left alone.
	api.setLease("setura-system", "setura-gateway", "another", 30)
	e.run(ctx)
	if holder, _, _ := api.leaseSpec("setura-system", "setura-gateway"); holder != "another" {
		t.Errorf("another replica's lease changed to %q", holder)
	}
}
