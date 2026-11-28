package gateway

import (
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// The Gateway API separates an invalid backendRef (500, ResolvedRefs=False) from
// a Service that exists and has no ready endpoints (503 recommended, same
// weighting rules, the reference still resolves).
func TestNoReadyEndpointsIs503AndInvalidRefIs500(t *testing.T) {
	be, _ := upstreams(t, "a")
	be["idle"] = m{"endpoints": []any{}}
	s := startServer(t, snap(httpGateway(""), map[string]m{
		"idle":    route("idle.test", rule("/", ref("idle", 1))),
		"missing": route("missing.test", rule("/", ref("nosuch", 1))),
		"split":   route("split.test", rule("/", ref("a", 1), ref("idle", 1))),
		"mixed":   route("mixed.test", rule("/", ref("idle", 1), ref("nosuch", 1))),
		"zero":    route("zero.test", rule("/", ref("a", 1), ref("idle", 0))),
	}, be), nil)

	if got := get(t, s, "idle.test", "/"); got.Status != 503 {
		t.Errorf("no ready endpoints: status %d, want 503", got.Status)
	}
	if got := get(t, s, "missing.test", "/"); got.Status != 500 {
		t.Errorf("missing Service: status %d, want 500", got.Status)
	}
	count := func(host string) map[int]int {
		out := map[int]int{}
		for i := 0; i < 200; i++ {
			out[get(t, s, host, "/").Status]++
		}
		return out
	}
	// The empty backend keeps its share: it is not renormalised onto the others.
	if got := count("split.test"); got[200] < 60 || got[503] < 60 || got[200]+got[503] != 200 {
		t.Errorf("split: %v, want about half 200 and half 503", got)
	}
	if got := count("mixed.test"); got[500] < 60 || got[503] < 60 || got[500]+got[503] != 200 {
		t.Errorf("mixed: %v, want about half 500 and half 503", got)
	}
	if got := count("zero.test"); got[200] != 200 {
		t.Errorf("weight 0: %v, want only 200", got)
	}

	doc := s.Status()
	resolved := func(name string) (string, string) {
		c := cond(doc.Routes["t/"+name].Parents[0].Conditions, "ResolvedRefs")
		return c.Status, c.Reason
	}
	if st, reason := resolved("idle"); st != "True" || reason != "ResolvedRefs" {
		t.Errorf("idle ResolvedRefs = %s/%s, want True/ResolvedRefs", st, reason)
	}
	if st, reason := resolved("missing"); st != "False" || reason != "BackendNotFound" {
		t.Errorf("missing ResolvedRefs = %s/%s, want False/BackendNotFound", st, reason)
	}

	metrics := metricsOf(s)
	for _, want := range []string{`setura_gateway_backend_endpoints{backend="t/idle:80"} 0`, `setura_gateway_backend_endpoints{backend="t/a:80"} 1`} {
		if !strings.Contains(metrics, want) {
			t.Errorf("metrics lack %s", want)
		}
	}

	// replay predicts the same codes.
	for host, want := range map[string]int{"idle.test": 503, "missing.test": 500} {
		if d := s.Table().Resolve(ReqSpec{Method: "GET", Host: host, Path: "/"}); d.Outcome != OutcomeNoBackend || d.Status != want {
			t.Errorf("replay %s: %s %d, want %s %d", host, d.Outcome, d.Status, OutcomeNoBackend, want)
		}
	}

	// why explains the 503.
	req, err := ParseExplainRequest("GET", "http://idle.test/", nil, "", "")
	if err != nil {
		t.Fatal(err)
	}
	req.Port, req.Live = 8080, true
	tr := Explain(s.Table(), req)
	if tr.Verdict != VerdictNoBackend || !strings.Contains(tr.Reason, "503") {
		t.Errorf("explain: %s %q", tr.Verdict, tr.Reason)
	}
	if tr.Winner == nil || len(tr.Winner.Backends) != 1 || tr.Winner.Backends[0].Status != "no-endpoints" {
		t.Errorf("explain backends: %+v", tr.Winner)
	}
}

// A Service whose pods are all unready answers 503 until one is ready, and 503
// again when they are gone. The reference resolves all along.
func TestKubernetesServiceWithoutReadyEndpoints(t *testing.T) {
	up := newUpstream(t, "u1")
	api := newFakeAPI(t)
	api.seed(up.addr())
	slice := func(ready bool) {
		api.put("endpointslices", "shop", "orders-abc", m{"metadata": m{"labels": m{"kubernetes.io/service-name": "orders"}},
			"endpoints": l{m{"addresses": l{hostOf(up.addr())}, "conditions": m{"ready": ready}}},
			"ports":     l{m{"name": "http", "port": portOf(up.addr())}}})
	}
	slice(false)
	s, _, _ := kubeServer(t, api, nil)
	status := func() int { return req(t, client(s.Addr(8080), nil), "http", "GET", "any.test", "/orders", "").Status }
	if got := status(); got != 503 {
		t.Fatalf("unready endpoints: %d, want 503", got)
	}
	waitFor(t, "ResolvedRefs=True", func() bool {
		st, _ := api.get("httproutes", "shop", "orders")["status"].(m)
		parents, _ := st["parents"].([]any)
		for _, p := range parents {
			if p.(m)["controllerName"] != ControllerName {
				continue
			}
			for _, c := range p.(m)["conditions"].([]any) {
				if c.(m)["type"] == "ResolvedRefs" {
					return c.(m)["status"] == "True"
				}
			}
		}
		return false
	})
	slice(true)
	waitFor(t, "ready endpoint served", func() bool { return status() == 200 })
	api.del("endpointslices", "shop", "orders-abc")
	waitFor(t, "503 without any slice", func() bool { return status() == 503 })
}

func TestNoReadyEndpointsOtherProtocols(t *testing.T) {
	idle := m{"idle": m{"endpoints": []any{}}}
	t.Run("grpc", func(t *testing.T) {
		raw := grpcSnap(grpcGateway(), map[string]m{grpcKeyT + "r": grpcRoute("web.test", grule(nil, gref("idle", 1)))}, idle, nil)
		s := startServerPorts(t, raw, map[int]int{8080: 0})
		got := grpcCall(t, h2cClient(s.Addr(8080)), "http", "web.test", "/pkg.Svc/Do", []string{"x"})
		if got.Status != "14" {
			t.Errorf("grpc-status %q, want 14 UNAVAILABLE (%+v)", got.Status, got)
		}
		if rc := cond(s.Status().Routes["GRPCRoute/t/r"].Parents[0].Conditions, "ResolvedRefs"); rc.Status != "True" {
			t.Errorf("ResolvedRefs: %+v", rc)
		}
	})
	t.Run("tcp and udp", func(t *testing.T) {
		res := m{gwKeyT + "gw": m{"gatewayClassName": "setura", "listeners": l{
			m{"name": "tcp", "protocol": "TCP", "port": 9000}, m{"name": "udp", "protocol": "UDP", "port": 9001}}},
			tcpKeyT + "r": l4Route("", 0, ref("idle", 1)), udpKeyT + "u": l4Route("", 0, ref("idle", 1))}
		s := startServer(t, snapRes(res, idle, nil), func(o *Options) { o.PortMap[9000], o.PortMap[9001] = 0, 0 })
		c, err := net.Dial("tcp", s.Addr(9000))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetReadDeadline(time.Now().Add(3 * time.Second))
		if n, err := c.Read(make([]byte, 8)); n != 0 || !errors.Is(err, io.EOF) {
			t.Errorf("TCP connection must be closed: %d %v", n, err)
		}
		u, err := net.Dial("udp", s.Addr(9001))
		if err != nil {
			t.Fatal(err)
		}
		defer u.Close()
		u.Write([]byte("ping"))
		u.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
		if n, err := u.Read(make([]byte, 8)); err == nil {
			t.Errorf("UDP datagram must be dropped, got %d bytes", n)
		}
		for _, key := range []string{"TCPRoute/t/r", "UDPRoute/t/u"} {
			if rc := cond(s.Status().Routes[key].Parents[0].Conditions, "ResolvedRefs"); rc.Status != "True" {
				t.Errorf("%s ResolvedRefs: %+v", key, rc)
			}
		}
	})
}

// An ExternalAuth service without ready endpoints cannot allow anything: the
// request is denied, as for any authorization service that cannot be reached.
func TestExternalAuthWithoutEndpointsFailsClosed(t *testing.T) {
	be, ups := upstreams(t, "a")
	be["authz"] = m{"endpoints": []any{}}
	s := startServer(t, snap(httpGateway(""), map[string]m{"r": authRoute("HTTP", "authz", nil)}, be), nil)
	if r := get(t, s, "auth.test", "/"); r.Status != 403 {
		t.Errorf("status %d, want 403", r.Status)
	}
	if n := len(ups["a"].seen()); n != 0 {
		t.Errorf("the backend saw %d requests that were never authorised", n)
	}
}
