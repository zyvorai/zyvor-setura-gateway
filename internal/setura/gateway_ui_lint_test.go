package setura

import (
	"encoding/json"
	"strings"
	"testing"
)

// lintedDoc is a config whose one route carries the given route annotations,
// rule filters and Gateway annotations.
func lintedDoc(t *testing.T, ann, gwAnn obj, filters []any) string {
	t.Helper()
	ref := obj{"name": "app", "port": 80}
	gw := obj{"gatewayClassName": "setura", "listeners": []any{obj{"name": "web", "protocol": "HTTP", "port": 8080}}}
	if gwAnn != nil {
		gw["setura.zyvor.dev/annotations"] = gwAnn
	}
	route := obj{"parentRefs": []any{obj{"name": "edge"}}, "hostnames": []any{"orders.test"},
		"rules": []any{obj{"backendRefs": []any{ref}, "filters": filters}}}
	if ann != nil {
		route["setura.zyvor.dev/annotations"] = ann
	}
	// The default namespace is written out in the route's key on purpose.
	raw, err := json.Marshal(obj{"schema": "setura.route-specs/v1", "namespace": "shop",
		"resources": obj{"gateways.gateway.networking.k8s.io/edge": gw, "httproutes.gateway.networking.k8s.io/shop/orders": route},
		"backends":  obj{"app:80": "127.0.0.1:1"}})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// What lint rejects in a file, the gateway's dashboard reports too, although
// compiling the file drops it.
func TestGatewayUIReportsWhatLintRejects(t *testing.T) {
	mirror := []any{obj{"type": "RequestMirror", "requestMirror": obj{"backendRef": obj{"name": "app", "port": 80},
		"setura.zyvor.dev/shadow-diff": obj{"bogus": true}}}}
	for name, tc := range map[string]struct {
		doc   string
		route bool // the finding is on the route
	}{
		"misspelt annotation":      {lintedDoc(t, obj{"setura.zyvor.dev/rate-limt": `{"rate":"1/m"}`}, nil, nil), true},
		"invalid rate limit":       {lintedDoc(t, obj{"setura.zyvor.dev/rate-limit": `{"nope":1}`}, nil, nil), true},
		"invalid compress":         {lintedDoc(t, obj{"setura.zyvor.dev/compress": `not json`}, nil, nil), true},
		"invalid load balancer":    {lintedDoc(t, obj{"setura.zyvor.dev/load-balancer.rule-9": `{}`}, nil, nil), true},
		"shadow-diff on a filter":  {lintedDoc(t, nil, nil, mirror), true},
		"misspelt gateway setting": {lintedDoc(t, nil, obj{"setura.zyvor.dev/client-alow": "x"}, nil), false},
	} {
		t.Run(name, func(t *testing.T) {
			var snap obj
			if err := json.Unmarshal([]byte(tc.doc), &snap); err != nil {
				t.Fatal(err)
			}
			report, err := Lint(snap)
			if err != nil {
				t.Fatal(err)
			}
			if report["ok"] == true {
				t.Fatalf("lint accepts the fixture: %v", report["findings"])
			}
			st := gatewayUIState(t, tc.doc)
			raw, _ := json.Marshal(st)
			var got struct {
				Summary struct {
					Status, Headline string
					Errors           int
				}
				Routes []struct {
					Status   string
					Findings []struct{ ID string }
				}
			}
			if err := json.Unmarshal(raw, &got); err != nil {
				t.Fatal(err)
			}
			if got.Summary.Status != "attention" || got.Summary.Errors == 0 {
				t.Errorf("summary %+v", got.Summary)
			}
			want, have := findingIDs(t, report), findingIDs(t, st)
			for id, n := range want {
				if have[id] != n {
					t.Errorf("lint %v, dashboard %v", want, have)
					break
				}
			}
			if tc.route && (len(got.Routes) != 1 || got.Routes[0].Status != "attention") {
				t.Errorf("route not marked: %+v", got.Routes)
			}
		})
	}
}

func TestLintMessagesOmitURLCredentials(t *testing.T) {
	doc := strings.Replace(lintedDoc(t, nil, nil, nil), `"127.0.0.1:1"`, `{"endpoints":["ftp://bob:hunter2@10.0.0.1/x"]}`, 1)
	var snap obj
	if err := json.Unmarshal([]byte(doc), &snap); err != nil {
		t.Fatal(err)
	}
	st, err := BuildUIState(snap, UIInput{Mode: "gateway"})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(st)
	if strings.Contains(string(raw), "hunter2") {
		t.Errorf("credentials served: %s", raw)
	}
}

// Under --ui-redact neither the state nor the live feed names a watched host,
// with or without a dot in it.
func TestWatchUIRedactsSingleLabelHosts(t *testing.T) {
	w := newWatcher([]ProbeOptions{NewProbe("http://localhost:8080/a"), NewProbe("https://intranet/")}, 0, nil)
	w.uiRedact = true
	b := newHealthBoard()
	r := w.dashboardRedactor()
	for _, target := range w.targets {
		b.Record(&Report{URL: target.URL, OK: true, Steps: map[string]*Step{"backend": {}}}, w.now())
	}
	raw, _ := json.Marshal(watchUIState(b, true, r)())
	feed := r.Mask("failed at dns: lookup INTRANET: no such host; dial localhost:8080", false)
	for _, s := range []string{string(raw), feed} {
		for _, host := range []string{"localhost", "intranet", "INTRANET"} {
			if strings.Contains(s, host) {
				t.Errorf("%q in %s", host, s)
			}
		}
	}
}
