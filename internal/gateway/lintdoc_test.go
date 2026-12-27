package gateway

import (
	"strings"
	"testing"
)

// On a cluster the dashboard lints the objects as written: an annotation added
// after start-up is seen whether or not it changes what is served.
func TestKubernetesLintInputKeepsAnnotations(t *testing.T) {
	up := newUpstream(t, "u1")
	api := newFakeAPI(t)
	api.seed(up.addr())
	s, _ := watchServer(t, api, nil)
	lint := func() string { return string(lintInput(s.lintSource(s.Table()))) }
	if strings.Contains(lint(), "rate-limt") {
		t.Fatal("annotation before it was added")
	}
	route := api.get("httproutes", "shop", "orders")
	meta, _ := route["metadata"].(m)
	meta["annotations"] = m{"setura.zyvor.dev/rate-limt": `{"rate":"1/m"}`, "example.com/note": "not-ours"}
	api.put("httproutes", "shop", "orders", route)
	waitFor(t, "annotation linted", func() bool { return strings.Contains(lint(), "setura.zyvor.dev/rate-limt") })
	if doc := lint(); strings.Contains(doc, "not-ours") {
		t.Errorf("foreign annotation kept: %s", doc)
	}
}
