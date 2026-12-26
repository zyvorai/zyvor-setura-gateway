package gateway

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Changing only the credentials of an auth annotation must reload: the old
// credential stops working and the new one starts.
func TestKubernetesAuthCredentialRotationReloads(t *testing.T) {
	up := newUpstream(t, "u")
	api := newFakeAPI(t)
	api.seed(up.addr())
	apiKey := func(key string) string {
		h, err := HashAPIKey(key)
		if err != nil {
			t.Fatal(err)
		}
		return `{"apiKey":{"keys":[{"name":"ci","hash":"` + h + `"}]}}`
	}
	basic := func(pw string) string {
		h, err := HashPassword(pw, 1000)
		if err != nil {
			t.Fatal(err)
		}
		return `{"basic":{"users":[{"name":"ops","hash":"` + h + `"}]}}`
	}
	set := func(auth string) {
		o := api.get("httproutes", "shop", "orders")
		o["metadata"].(map[string]any)["annotations"] = map[string]any{AuthKey: auth}
		api.put("httproutes", "shop", "orders", o)
	}
	set(apiKey("old-key"))
	s, _, _ := kubeServer(t, api, nil)
	status := func(header, value string) int {
		return req(t, client(s.Addr(8080), nil), "http", "GET", "any.test", "/orders", "", header, value).Status
	}
	basicHeader := func(pw string) string { return "Basic " + base64.StdEncoding.EncodeToString([]byte("ops:"+pw)) }

	for _, c := range []struct {
		name, auth, header, old, new string
	}{
		{"apiKey hash", apiKey("new-key"), "X-API-Key", "old-key", "new-key"},
		{"basic hash", basic("new-pw"), "Authorization", basicHeader("old-pw"), basicHeader("new-pw")},
	} {
		if c.name == "basic hash" {
			set(basic("old-pw"))
			waitFor(t, "switch to basic", func() bool { return status("Authorization", c.old) == 200 })
		}
		if got := status(c.header, c.old); got != 200 {
			t.Fatalf("%s: old credential before the change: %d", c.name, got)
		}
		set(c.auth)
		time.Sleep(500 * time.Millisecond) // many poll intervals
		if o, n := status(c.header, c.old), status(c.header, c.new); o != 401 || n != 200 {
			t.Errorf("%s: after rotation old credential = %d (want 401), new = %d (want 200)", c.name, o, n)
		}
	}
}

// The signature covers every value /config hides and the value of an invalid
// annotation, for HTTP and gRPC routes, and /config still redacts.
func TestKubernetesSignatureSeesHiddenAuth(t *testing.T) {
	api := newFakeAPI(t)
	api.seed("127.0.0.1:1")
	ks := NewKubeSource(api.URL, api.Client(), func() string { return "test-token" }, nil)
	ks.Poll = true
	keys := func(k string) string { return `{"apiKey":{"keys":[{"name":"ci","key":"` + k + `"}]}}` }
	jwks := func(q string) string {
		return `{"jwt":{"audience":["a"],"jwksUri":"https://idp.test/keys?t=` + q + `"}}`
	}
	for _, kind := range []string{"httproutes", "grpcroutes"} {
		load := func(auth string) *Loaded {
			api.put(kind, "shop", "r", m{"metadata": m{"annotations": m{AuthKey: auth}},
				"spec": m{"parentRefs": l{m{"name": "edge", "namespace": "infra"}},
					"rules": l{m{"backendRefs": l{m{"name": "orders", "port": 80}}}}}})
			ld, err := ks.Load(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			return ld
		}
		for name, v := range map[string][2]string{
			"clear key":        {keys("one-secret"), keys("two-secret")},
			"jwks query":       {jwks("one-secret"), jwks("two-secret")},
			"invalid value":    {`{"ipAlow":[]}`, `{"ipDney":[]}`},
			"valid to invalid": {`{}`, `{`},
		} {
			a, b := load(v[0]), load(v[1])
			if a.Hash == b.Hash {
				t.Errorf("%s %s: the hash did not change", kind, name)
			}
			if again := load(v[1]); again.Hash != b.Hash {
				t.Errorf("%s %s: the hash is not stable", kind, name)
			}
			dump, err := json.Marshal(b.Config)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(dump), "two-secret") {
				t.Errorf("%s %s: the configuration dump shows a secret", kind, name)
			}
		}
		api.del(kind, "shop", "r")
	}
}

// A file source hashes the bytes it read, so a rotated hash reloads.
func TestFileSourceAuthRotationChangesHash(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gw.json")
	load := func(hash string) string {
		doc := `{"schema":"setura.route-specs/v1","namespace":"shop","resources":{"httproutes.gateway.networking.k8s.io/r":{"rules":[{"setura.zyvor.dev/auth":{"apiKey":{"keys":[{"name":"ci","hash":"` + hash + `"}]}}}]}}}`
		if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
		ld, err := FileSource{Path: path}.Load(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return ld.Hash
	}
	one, err := HashAPIKey("one")
	if err != nil {
		t.Fatal(err)
	}
	two, err := HashAPIKey("two")
	if err != nil {
		t.Fatal(err)
	}
	if load(one) == load(two) {
		t.Fatal("the hash did not change")
	}
}
