package setura

import (
	"bytes"
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	builtin "github.com/zyvorai/zyvor-setura-gateway/internal/gateway"
)

func TestUIStateRuleSplitIsPerRule(t *testing.T) {
	rule := obj{"backendRefs": []any{obj{"name": "a", "port": 80}, obj{"name": "b", "port": 80}}}
	snap := obj{"schema": "setura.route-specs/v1", "namespace": "d", "resources": obj{
		"httproutes.gateway.networking.k8s.io/r": obj{"rules": []any{rule, rule}},
	}}
	count := func(n int) obj { return obj{"requests": n, "status": obj{}} }
	st, err := BuildUIState(snap, UIInput{Stats: obj{
		"backends":     obj{"d/a:80": count(10), "d/b:80": count(7)},
		"ruleBackends": obj{builtin.RuleBackendKey("HTTPRoute", "d/r", 0, "d/a:80"): count(10), builtin.RuleBackendKey("HTTPRoute", "d/r", 1, "d/b:80"): count(7)},
	}})
	if err != nil {
		t.Fatal(err)
	}
	rules := asList(asMap(asList(st["routes"])[0])["rules"])
	for i, want := range [][2]float64{{10, 0}, {0, 7}} {
		for j, b := range asList(asMap(rules[i])["backends"]) {
			if got := fnum(asMap(b)["ruleRequests"]); got != want[j] {
				t.Errorf("rule %d backend %d: ruleRequests %v, want %v", i+1, j, got, want[j])
			}
		}
	}
	// The totals the map draws stay per backend.
	if got := fnum(asMap(asList(asMap(rules[1])["backends"])[0])["requests"]); got != 10 {
		t.Errorf("backend total %v", got)
	}
}

func TestRedactStableAcrossRefreshes(t *testing.T) {
	r := NewRedactor(nil)
	build := func(hosts ...string) string {
		var l []any
		for _, h := range hosts {
			l = append(l, obj{"url": "http://" + h + "/"})
		}
		b, _ := json.Marshal(scrub(obj{"targets": l}, true, r))
		return string(b)
	}
	first := build("one.example.com", "two.example.com")
	second := build("new.example.com", "two.example.com", "one.example.com")
	for _, p := range regexp.MustCompile(`host-\d`).FindAllString(first, -1) {
		if !strings.Contains(second, p) {
			t.Errorf("%s gone: %s then %s", p, first, second)
		}
	}
	if !strings.Contains(second, `"http://host-3/"},{"url":"http://host-2/"},{"url":"http://host-1/"}`) {
		t.Errorf("renumbered: %s", second)
	}
	// Without a shared Redactor, the numbering follows key order, not map order.
	in := obj{"a": "x.example.com", "b": "y.example.com", "c": "z.example.com"}
	for i := 0; i < 20; i++ {
		if got := scrub(in, true, nil); got["a"] != "host-1" || got["c"] != "host-3" {
			t.Fatalf("order: %v", got)
		}
	}
}

func TestLintMisplacedShadowDiffKey(t *testing.T) {
	filter := obj{"type": "RequestMirror", "requestMirror": obj{"backendRef": obj{"name": "s", "port": 80}}, builtin.ShadowDiffKey: obj{"sample": 100}}
	got := shadowRules(obj{route + "/r": obj{"rules": []any{obj{"filters": []any{filter}}}}}, "d")
	if len(got) != 1 || got[0]["id"] != "SET015" || !strings.Contains(asStr(got[0]["message"]), "inside requestMirror") {
		t.Fatalf("findings %v", got)
	}
}

func TestEveryRuleHasHelp(t *testing.T) {
	for _, r := range Rules {
		if h := ruleHelp[r.ID]; h.Title == "" || h.Why == "" || h.Fix == "" {
			t.Errorf("%s has no title, why and fix", r.ID)
		}
	}
}

func TestLicenceShowNoKeyJSON(t *testing.T) {
	var o, e bytes.Buffer
	getenv := func(k string) string {
		if k == "SETURA_LICENCE_FILE" {
			return t.TempDir() + "/none"
		}
		return ""
	}
	if c := runLicence([]string{"show", "--format", "json"}, strings.NewReader(""), &o, &e, getenv, time.Now()); c != 1 {
		t.Fatalf("exit %d %s", c, e.String())
	}
	var r LicenceResult
	if err := json.Unmarshal(o.Bytes(), &r); err != nil || r.Valid || r.Status != "unlicensed" || !strings.Contains(r.Message, "no key found") {
		t.Fatalf("%v %s", err, o.String())
	}
}

func TestWhyRejectsUnknownRateKey(t *testing.T) {
	var o, e bytes.Buffer
	code := Main([]string{"why", "--config", "../../examples/builtin-demo.json", "--rate-key", "bogus", "http://orders.mactra.test/checkout"}, &o, &e)
	if code != 2 || !strings.Contains(e.String(), "--rate-key") {
		t.Fatalf("exit %d: %s", code, e.String())
	}
}

func TestHistoryWithoutFileShowsExampleOnce(t *testing.T) {
	var o, e bytes.Buffer
	if code := Main([]string{"history"}, &o, &e); code != 2 {
		t.Fatalf("exit %d", code)
	}
	seen := map[string]bool{}
	for _, l := range strings.Split(strings.TrimSpace(e.String()), "\n") {
		if seen[l] && strings.TrimSpace(l) != "" {
			t.Errorf("repeated line %q in %s", l, e.String())
		}
		seen[l] = true
	}
}

func TestACMEDocListenersLint(t *testing.T) {
	doc, err := os.ReadFile("../../docs/certificates.md")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile("(?s)```json\n(\"listeners\": \\[.*?\\])\n```").FindSubmatch(doc)
	if m == nil {
		t.Fatal("no listeners example")
	}
	var spec obj
	if err := json.Unmarshal([]byte("{"+string(m[1])+"}"), &spec); err != nil {
		t.Fatal(err)
	}
	spec["gatewayClassName"] = "setura"
	rep, err := Lint(obj{"schema": "setura.route-specs/v1", "namespace": "d", "resources": obj{gateway + "/gw": spec}})
	if err != nil || len(asList(rep["findings"])) != 0 {
		t.Fatalf("%v %v", err, rep["findings"])
	}
}
