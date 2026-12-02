package contract

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFmtInt(t *testing.T) {
	for in, want := range map[int64]string{0: "0", 7: "7", 999: "999", 1000: "1,000", 12345: "12,345", 1234567: "1,234,567", 1000000000: "1,000,000,000"} {
		if got := FmtInt(in); got != want {
			t.Errorf("FmtInt(%d) = %q, want %q", in, got, want)
		}
	}
}

func TestKindTitle(t *testing.T) {
	for _, k := range []string{KindShadow, KindZombie, KindDrift, KindAuth} {
		if KindTitle(k) == "" {
			t.Errorf("kind %q has no title", k)
		}
	}
	if KindTitle("unknown") != "" {
		t.Error("an unknown kind has no title")
	}
}

func TestItoa(t *testing.T) {
	for in, want := range map[int]string{0: "0", 9: "9", 10: "10", 123: "123", 4096: "4096"} {
		if got := itoa(in); got != want {
			t.Errorf("itoa(%d) = %q, want %q", in, got, want)
		}
	}
}

func TestNormTurnsEveryParameterIntoABraceholder(t *testing.T) {
	for in, want := range map[string]string{
		"":                       "/",
		"/":                      "/",
		"/users/{id}":            "/users/{}",
		"users/{id}/orders/{n}/": "/users/{}/orders/{}",
		"/a/{}/b":                "/a/{}/b",
		"/v1/{x}y":               "/v1/{x}y", // only whole segments are parameters
	} {
		if got := Norm(in); got != want {
			t.Errorf("Norm(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestLoadSpecFile(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "api.json")
	if err := os.WriteFile(good, []byte(`{"openapi":"3.0.0","paths":{"/users/{id}":{"get":{}}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := LoadSpecFile(good)
	if err != nil || s.Source != good {
		t.Fatalf("LoadSpecFile: %+v %v", s, err)
	}
	if _, err := LoadSpecFile(filepath.Join(dir, "missing.json")); err == nil {
		t.Error("a missing file must fail")
	}
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte(`{"openapi":`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSpecFile(bad); err == nil || !strings.Contains(err.Error(), bad) {
		t.Errorf("a parse error must name the file, got %v", err)
	}
}

func TestLearnerEnableAndSource(t *testing.T) {
	l := NewLearner(10)
	l.Enable(true)
	if !l.Enabled() {
		t.Error("Enable(true)")
	}
	l.Enable(false)
	if l.Enabled() {
		t.Error("Enable(false)")
	}
	l.SetSource("gateway-1")
	if eps, reqs, dropped := l.Stats(); eps != 0 || reqs != 0 || dropped != 0 {
		t.Errorf("fresh learner: %d %d %d", eps, reqs, dropped)
	}
}
