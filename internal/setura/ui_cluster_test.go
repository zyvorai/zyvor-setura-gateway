package setura

import (
	"encoding/json"
	"testing"
)

// On a cluster the gateway keys every object "ns/name" in a snapshot with no
// namespace of its own; counts and parent links must still be found.
func TestUIStateClusterNames(t *testing.T) {
	var snap obj
	if err := json.Unmarshal([]byte(`{"schema":"setura.route-specs/v1","namespace":"","resources":{
	  "gateways.gateway.networking.k8s.io/shop/edge":{"gatewayClassName":"setura","listeners":[{"name":"web","port":80,"protocol":"HTTP"}]},
	  "httproutes.gateway.networking.k8s.io/shop/app":{"parentRefs":[{"name":"edge","sectionName":"web"}],"rules":[{"backendRefs":[{"name":"api","port":8080}]}]}
	}}`), &snap); err != nil {
		t.Fatal(err)
	}
	st, err := BuildUIState(snap, UIInput{Mode: "gateway", Stats: obj{
		"routes":   obj{"shop/app": obj{"requests": 3}},
		"backends": obj{"shop/api:8080": obj{"requests": 3, "status": obj{"5xx": 1}}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	route := asMap(asList(st["routes"])[0])
	gw := asMap(asList(st["gateways"])[0])
	if got := asMap(asList(route["parents"])[0])["gateway"]; got != gw["name"] {
		t.Errorf("parent gateway %v does not match gateway %v", got, gw["name"])
	}
	if got := asMap(asList(gw["listeners"])[0])["routes"]; got != 1 {
		t.Errorf("listener routes = %v", got)
	}
	b := asMap(asList(asMap(asList(route["rules"])[0])["backends"])[0])
	if b["namespace"] != "shop" || b["requests"] != 3.0 {
		t.Errorf("backend = %v", b)
	}
	if asMap(route["traffic"])["requests"] != 3.0 {
		t.Errorf("route traffic = %v", route["traffic"])
	}
}
