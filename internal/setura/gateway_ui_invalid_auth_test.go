package setura

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	builtin "github.com/zyvorai/zyvor-setura-gateway/internal/gateway"
)

// A route with an auth annotation the gateway cannot use is not served; on a
// cluster the dashboard must say so.
func TestGatewayUIReportsInvalidAuthAnnotation(t *testing.T) {
	gw := "/apis/gateway.networking.k8s.io/v1/"
	for name, value := range map[string]string{
		"unknown field": `{"apiKeys":{}}`,
		"not JSON":      `{"apiKey":`,
		"no keys":       `{"apiKey":{"keys":[]}}`,
	} {
		items := map[string][]any{
			gw + "gatewayclasses": {obj{"metadata": obj{"name": "setura"}, "spec": obj{"controllerName": builtin.ControllerName}}},
			gw + "gateways": {obj{"metadata": obj{"name": "edge", "namespace": "shop"}, "spec": obj{"gatewayClassName": "setura",
				"listeners": []any{obj{"name": "web", "protocol": "HTTP", "port": 8080}}}}},
			gw + "httproutes": {obj{"metadata": obj{"name": "orders", "namespace": "shop", "annotations": obj{builtin.AuthKey: value}},
				"spec": obj{"parentRefs": []any{obj{"name": "edge"}}, "rules": []any{obj{}}}}},
		}
		api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			json.NewEncoder(w).Encode(obj{"items": items[r.URL.Path], "metadata": obj{"resourceVersion": "1"}})
		}))
		defer api.Close()
		ld, err := builtin.NewKubeSource(api.URL, api.Client(), func() string { return "t" }, nil).Load(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		s := builtin.New(builtin.Options{PortMap: map[int]int{8080: 0}, Admin: "off"})
		defer s.Close()
		if err := s.Apply(ld); err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		s.UIHandler("").ServeHTTP(w, httptest.NewRequest("GET", "http://127.0.0.1/api/state", nil))
		if n := findingIDs(t, json.RawMessage(w.Body.Bytes()))["SET018"]; n != 1 {
			t.Errorf("%s: %d SET018 findings, want 1: %s", name, n, strings.TrimSpace(w.Body.String()))
		}
	}
}
