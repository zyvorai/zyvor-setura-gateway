package gateway

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// balancer stands in for a Service: each new TCP connection goes to one of the
// current endpoints, and established connections stay where they are. Like
// kube-proxy it learns of a membership change only when someone tells it.
type balancer struct {
	ln   net.Listener
	mu   sync.Mutex
	eps  []string
	next int
}

func newBalancer(t *testing.T, eps ...string) *balancer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	b := &balancer{ln: ln, eps: eps}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go b.forward(c)
		}
	}()
	return b
}

func (b *balancer) set(eps ...string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.eps = eps
}

func (b *balancer) forward(c net.Conn) {
	defer c.Close()
	b.mu.Lock()
	ep := b.eps[b.next%len(b.eps)]
	b.next++
	b.mu.Unlock()
	up, err := net.Dial("tcp", ep)
	if err != nil {
		return // the client sees its connection die, as with a stale endpoint
	}
	defer up.Close()
	done := make(chan struct{}, 2)
	pipe := func(dst, src net.Conn) {
		io.Copy(dst, src)
		dst.(*net.TCPConn).CloseWrite()
		done <- struct{}{}
	}
	go pipe(up, c)
	go pipe(c, up)
	<-done
	<-done
}

// Replacing a gateway instance under load must not fail a request: the new one
// is added, the old one is told to stop, and the balancer notices only later.
func TestRolloutIsLossless(t *testing.T) {
	const (
		propagation = 300 * time.Millisecond // until the balancer drops the old instance
		delay       = 900 * time.Millisecond
		slow        = 1500 * time.Millisecond // outlives the delay: the drain phase has to wait for it
	)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			time.Sleep(slow)
		} else {
			time.Sleep(2 * time.Millisecond)
		}
		io.Copy(io.Discard, r.Body)
		io.WriteString(w, "ok")
	}))
	defer up.Close()
	path := filepath.Join(t.TempDir(), "cfg.json")
	writeFile(t, path, configFor(map[string]any{"a": strings.TrimPrefix(up.URL, "http://")}, "a"))
	start := func() (*Server, context.CancelFunc, chan error) {
		return startFile(t, path, func(o *Options) {
			o.Admin = "off"
			drainOptions(o, delay, 5*time.Second)
		})
	}
	old, stopOld, oldDone := start()
	lb := newBalancer(t, old.Addr(8080))

	var sent, failed atomic.Int64
	var mu sync.Mutex
	var failures []string
	send := func(c *http.Client, target string) {
		// POST: net/http does not silently retry it, so every lost request shows.
		resp, err := c.Post("http://"+lb.ln.Addr().String()+target, "text/plain", strings.NewReader("x"))
		sent.Add(1)
		if err == nil {
			var body []byte
			body, err = io.ReadAll(resp.Body)
			resp.Body.Close()
			if err == nil && (resp.StatusCode != 200 || string(body) != "ok") {
				err = fmt.Errorf("status %d body %q", resp.StatusCode, body)
			}
		}
		if err != nil {
			failed.Add(1)
			mu.Lock()
			if !slices.Contains(failures, err.Error()) && len(failures) < 5 {
				failures = append(failures, err.Error())
			}
			mu.Unlock()
		}
	}
	ctx, stopLoad := context.WithCancel(context.Background())
	defer stopLoad()
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// Half of the clients keep their connection, half dial per request.
			c := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DisableKeepAlives: i%2 == 0}}
			defer c.CloseIdleConnections()
			for ctx.Err() == nil {
				send(c, "/")
				time.Sleep(3 * time.Millisecond)
			}
		}()
	}
	time.Sleep(200 * time.Millisecond)

	// The rollout: the replacement becomes ready and joins, a long request is in
	// flight on the old instance, and the old instance is told to stop.
	replacement, _, _ := start()
	wg.Add(1)
	go func() {
		defer wg.Done()
		c := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
		send(c, "/slow")
	}()
	time.Sleep(100 * time.Millisecond)
	lb.set(old.Addr(8080), replacement.Addr(8080))
	oldAddr, newAddr := old.Addr(8080), replacement.Addr(8080)
	time.Sleep(100 * time.Millisecond)
	stopped := time.Now()
	stopOld()
	time.AfterFunc(propagation, func() { lb.set(newAddr) })

	select {
	case err := <-oldDone:
		if err != nil {
			t.Errorf("old instance: %v", err)
		}
		oldDone <- nil // for the cleanup of startFile
	case <-time.After(8 * time.Second):
		t.Fatal("the old instance did not exit")
	}
	exited := time.Since(stopped)
	time.Sleep(200 * time.Millisecond)
	stopLoad()
	wg.Wait()

	if n := failed.Load(); n != 0 {
		t.Errorf("%d of %d requests failed during the rollout: %q", n, sent.Load(), failures)
	}
	t.Logf("%d requests, %d failed; old instance exited %s after it was told to stop", sent.Load(), failed.Load(), exited.Round(time.Millisecond))
	if sent.Load() < 200 {
		t.Errorf("only %d requests: the load did not run", sent.Load())
	}
	if c, err := net.DialTimeout("tcp", oldAddr, time.Second); err == nil {
		c.Close()
		t.Error("the old instance still accepts connections after it exited")
	} else if errors.Is(err, context.DeadlineExceeded) {
		t.Error(err)
	}
}
