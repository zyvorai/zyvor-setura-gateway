package gateway

import (
	"os"
	"regexp"
	"testing"
)

// The compose demo stack publishes the admin port, so it binds it inside the
// container to a non-loopback address. The gateway refuses that without a token,
// and /ready must stay open for the health check of deploy-remote.sh.
func TestComposeAdminIsStartable(t *testing.T) {
	b, err := os.ReadFile("../../compose.yaml")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`--admin=(\S+)`).FindSubmatch(b)
	if m == nil {
		t.Fatal("compose.yaml has no --admin flag")
	}
	token := ""
	if regexp.MustCompile(`(?m)^\s+SETURA_ADMIN_TOKEN:`).Match(b) {
		token = "set"
	}
	if err := checkAdminBind(string(m[1]), token); err != nil {
		t.Fatalf("compose.yaml gateway cannot start: %v", err)
	}
	if !regexp.MustCompile(`(?m)^\s+- --admin-open-ready$`).Match(b) {
		t.Fatal("compose.yaml needs --admin-open-ready for the tokenless health check")
	}
	s, err := os.ReadFile("../../scripts/deploy-remote.sh")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`for v in [^\n]*\bSETURA_ADMIN_TOKEN\b`).Match(s) {
		t.Fatal("scripts/deploy-remote.sh does not generate SETURA_ADMIN_TOKEN")
	}
}
