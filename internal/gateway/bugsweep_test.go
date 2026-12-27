package gateway

import (
	"flag"
	"io"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestHupWithoutAccessLogFileIsHarmless(t *testing.T) {
	for _, log := range []string{"", "off", "-"} {
		var f runFlags
		addRunFlags(flag.NewFlagSet("t", flag.ContinueOnError), &f)
		f.accessLog = log
		closeFn, err := f.finish(io.Discard, io.Discard, nil)
		if err != nil {
			t.Fatal(err)
		}
		// Unhandled, this would kill the test binary.
		if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
			t.Fatal(err)
		}
		time.Sleep(100 * time.Millisecond)
		closeFn()
	}
}

func TestStatsPerRuleBackend(t *testing.T) {
	be, _ := upstreams(t, "a")
	s := startServer(t, snap(httpGateway(""), map[string]m{"r": route("", rule("/one", ref("a", 1)), rule("/two", ref("a", 1)))}, be), nil)
	for _, p := range []string{"/one", "/one", "/two"} {
		get(t, s, "x.test", p)
	}
	waitFor(t, "rule counters", func() bool {
		got := s.Stats().Snapshot()["ruleBackends"].(map[string]Counter)
		return got[RuleBackendKey("HTTPRoute", "t/r", 0, "t/a:80")].Requests == 2 &&
			got[RuleBackendKey("HTTPRoute", "t/r", 1, "t/a:80")].Requests == 1
	})
}

func TestListeningSchemeL4(t *testing.T) {
	for _, proto := range []string{"TCP", "UDP"} {
		key, lower := tcpKeyT, "tcp"
		if proto == "UDP" {
			key, lower = udpKeyT, "udp"
		}
		res := m{gwKeyT + "gw": l4Gateway(proto, 9000), key + "r": l4Route("", 0, ref("a", 1))}
		s := startServer(t, snapRes(res, map[string]any{"a": "127.0.0.1:9"}, nil), func(o *Options) { o.PortMap[9000] = 0 })
		if got := strings.Join(s.Listening(), "\n"); !strings.Contains(got, lower+"://*") || strings.Contains(got, "http") {
			t.Errorf("%s: %s", proto, got)
		}
	}
}
