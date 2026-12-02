package gateway

// Graceful shutdown: how a gateway leaves without failing requests.
//
// Closing the listeners the moment the process is told to stop loses requests,
// because whoever sends traffic (kube-proxy, a load balancer) learns that this
// instance is going away only some time later. So shutdown has two phases:
//
//  1. Delay (--shutdown-delay): /ready answers 503, status leadership is given
//     up, and the listeners keep accepting and serving, with configuration
//     updates still applied. HTTP responses ask the client to move on
//     ("Connection: close" on HTTP/1.1, GOAWAY on HTTP/2).
//  2. Drain (--shutdown-timeout): the listeners close and requests, upgraded
//     connections and TCP connections still open get that long to finish. What
//     is left is cut.

import (
	"context"
	"net/http"
	"sync"
	"time"
)

const (
	// DefaultShutdownTimeout is how long open requests and connections get to
	// finish once the listeners have closed.
	DefaultShutdownTimeout = 20 * time.Second
	// DefaultKubeShutdownDelay is --shutdown-delay with --kubernetes: long enough
	// for endpoint removal to reach kube-proxy on a healthy cluster. Delay plus
	// timeout stay under the Kubernetes default grace period of 30s.
	DefaultKubeShutdownDelay = 5 * time.Second
)

// Resigner is implemented by sources that hold a leadership a draining gateway
// should hand to another replica at once.
type Resigner interface{ Resign() }

// Draining reports whether shutdown has begun. A draining gateway is not ready
// but still serves.
func (s *Server) Draining() bool { return s.draining.Load() }

// InFlight is the number of HTTP requests, upgraded connections included, the
// data plane is handling now.
func (s *Server) InFlight() int64 { return s.inflight.Load() }

// announceDrain tells an HTTP client whose request is answered during shutdown
// to open its next request elsewhere. On HTTP/2 the standard library turns the
// header into a GOAWAY. An upgrade needs its Connection header, so it is left.
func (s *Server) announceDrain(w http.ResponseWriter, r *http.Request) {
	if s.draining.Load() && r.Header.Get("Upgrade") == "" {
		w.Header().Set("Connection", "close")
	}
}

// drainPorts closes every listener at once and waits, until ctx ends, for what
// is still open on them. Whatever remains is closed.
func (s *Server) drainPorts(ctx context.Context) {
	s.mu.Lock()
	var ports []*boundPort
	for p, bp := range s.ports {
		ports = append(ports, bp)
		delete(s.ports, p)
	}
	s.mu.Unlock()
	var wg sync.WaitGroup
	for _, bp := range ports {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if bp.udp != nil {
				bp.udp.drain(ctx, s.opts.UDPGrace)
				return
			}
			bp.shutdown(ctx)
		}()
	}
	wg.Wait()
}

// waitInFlight waits, until ctx ends, for the handlers still running. After
// drainPorts those are hijacked connections (WebSocket and other upgrades),
// which http.Server.Shutdown does not wait for.
func (s *Server) waitInFlight(ctx context.Context) {
	tk := time.NewTicker(10 * time.Millisecond)
	defer tk.Stop()
	for s.inflight.Load() > 0 {
		select {
		case <-ctx.Done():
			return
		case <-tk.C:
		}
	}
}

// drain runs both phases of a graceful shutdown. reload applies configuration
// changes during the delay; tick and wake are the events that ask for one.
func (s *Server) drain(src Source, tick <-chan time.Time, wake <-chan struct{}, reload func(context.Context)) {
	s.draining.Store(true)
	if r, ok := src.(Resigner); ok {
		r.Resign()
	}
	if d := s.opts.ShutdownDelay; d > 0 {
		s.diag("shutting down: not ready, still accepting connections for %s", d)
		ctx, cancel := context.WithTimeout(context.Background(), d)
		defer cancel()
		for ctx.Err() == nil {
			select {
			case <-ctx.Done():
			case <-tick:
				reload(ctx)
			case <-wake:
				reload(ctx)
			}
		}
	}
	timeout := s.opts.ShutdownTimeout
	if timeout <= 0 {
		timeout = DefaultShutdownTimeout
	}
	s.diag("shutting down: listeners closing, waiting up to %s for open requests", timeout)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	start := time.Now()
	s.drainPorts(ctx)
	s.waitInFlight(ctx)
	if ctx.Err() != nil {
		s.diag("shutting down: %s passed, cutting what is still open", timeout)
		return
	}
	s.diag("shutting down: drained in %s", time.Since(start).Round(time.Millisecond))
}
