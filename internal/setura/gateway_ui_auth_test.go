package setura

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	builtin "github.com/zyvorai/zyvor-setura-gateway/internal/gateway"
)

// authDoc is a config with hashed and clear-text credentials on HTTP and gRPC
// routes, and the strings none of which the dashboard may ever show.
func authDoc(t *testing.T) (string, []string) {
	t.Helper()
	keyHash, err := builtin.HashAPIKey("the-hashed-api-key")
	if err != nil {
		t.Fatal(err)
	}
	pwHash, err := builtin.HashPassword("the-hashed-password", 1000)
	if err != nil {
		t.Fatal(err)
	}
	refs := []any{obj{"name": "app", "port": 80}}
	parents := []any{obj{"name": "edge"}}
	rule := func(auth obj) obj { return obj{builtin.AuthKey: auth, "backendRefs": refs} }
	raw, err := json.Marshal(obj{"schema": "setura.route-specs/v1", "namespace": "shop",
		"resources": obj{
			"gateways.gateway.networking.k8s.io/edge": obj{"gatewayClassName": "setura",
				"listeners": []any{obj{"name": "web", "protocol": "HTTP", "port": 8080}}},
			"httproutes.gateway.networking.k8s.io/orders": obj{"parentRefs": parents, "hostnames": []any{"orders.test"}, "rules": []any{
				rule(obj{"apiKey": obj{"keys": []any{obj{"name": "ci", "hash": keyHash}}}}),
				rule(obj{"basic": obj{"users": []any{obj{"name": "ops", "hash": pwHash}}}}),
				rule(obj{"apiKey": obj{"keys": []any{obj{"name": "dev", "key": "the-clear-api-key"}}}}),
				rule(obj{"basic": obj{"users": []any{obj{"name": "dev", "password": "the-clear-password"}}}}),
				rule(obj{"jwt": obj{"audience": []any{"shop"}, "jwksUri": "https://u:the-url-password@idp.test/keys?t=the-url-token"}}),
			}},
			"grpcroutes.gateway.networking.k8s.io/stock": obj{"parentRefs": parents, "hostnames": []any{"stock.test"}, "rules": []any{
				rule(obj{"apiKey": obj{"keys": []any{obj{"name": "ci", "hash": keyHash}}}}),
			}},
		},
		"backends": obj{"app:80": "127.0.0.1:1"}})
	if err != nil {
		t.Fatal(err)
	}
	secrets := []string{"the-clear-api-key", "the-clear-password", "the-url-password", "the-url-token"}
	for _, h := range []string{keyHash, pwHash} {
		parts := strings.Split(h, "$")
		secrets = append(secrets, parts[len(parts)-2], parts[len(parts)-1]) // salt and digest
	}
	return string(raw), secrets
}

func findingIDs(t *testing.T, doc any) map[string]int {
	t.Helper()
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Findings []struct{ ID, Resource, Message string }
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	n := map[string]int{}
	for _, f := range v.Findings {
		n[f.ID]++
	}
	return n
}

// The dashboard lints the real configuration: valid hashes raise nothing, as
// linting the file does, and a hash that really is malformed still does.
func TestGatewayUIStateLintsRealAuth(t *testing.T) {
	doc, _ := authDoc(t)
	var snap obj
	if err := json.Unmarshal([]byte(doc), &snap); err != nil {
		t.Fatal(err)
	}
	report, err := Lint(snap)
	if err != nil {
		t.Fatal(err)
	}
	file, ui := findingIDs(t, report), findingIDs(t, gatewayUIState(t, doc))
	if ui["SET018"] != 0 || file["SET018"] != 0 || ui["SET017"] != file["SET017"] || ui["SET016"] != file["SET016"] {
		t.Errorf("file lint %v, dashboard %v", file, ui)
	}
	bad := strings.Replace(doc, `"hash":"pbkdf2-sha256$`, `"hash":"nonsense$`, 1)
	if n := findingIDs(t, gatewayUIState(t, bad))["SET018"]; n != 1 {
		t.Errorf("malformed hash: %d SET018 findings, want 1", n)
	}
}

// Linting the real configuration must not put any of its secrets into anything
// the dashboard serves: the state, the changes list or a change's detail.
func TestGatewayUINeverServesAuthSecrets(t *testing.T) {
	doc, secrets := authDoc(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "gw.json")
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	// A backup that differs in auth, a route and a malformed hash.
	old := strings.Replace(doc, `"name":"ci"`, `"name":"old-ci"`, 1)
	old = strings.Replace(old, `"hash":"pbkdf2-sha256$`, `"hash":"nonsense$`, 1)
	old = strings.Replace(old, "orders.test", "old.test", 1)
	meta, err := newHistStore(path).add([]byte(old), histMeta{Reason: "rollout"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := builtin.ParseConfig([]byte(doc), dir)
	if err != nil {
		t.Fatal(err)
	}
	s := builtin.New(builtin.Options{PortMap: map[int]int{8080: 0}, Admin: "off", ConfigPath: path})
	t.Cleanup(s.Close)
	if err := s.Apply(&builtin.Loaded{Config: cfg, Hash: "h"}); err != nil {
		t.Fatal(err)
	}
	h := s.UIHandler("")
	for _, url := range []string{"/api/state", "/api/changes", "/api/changes/" + meta.ID, "/api/connections", "/api/inventory"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "http://127.0.0.1"+url, nil))
		if strings.HasPrefix(url, "/api/changes") || url == "/api/state" {
			if w.Code != 200 {
				t.Fatalf("%s: status %d: %s", url, w.Code, w.Body)
			}
		}
		for _, secret := range secrets {
			if strings.Contains(w.Body.String(), secret) {
				t.Errorf("%s exposes %q", url, secret)
			}
		}
	}
}
