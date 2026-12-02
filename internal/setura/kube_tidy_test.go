package setura

import (
	"strings"
	"testing"
)

func TestNewKubectlErrorDropsRepeatedKlogLines(t *testing.T) {
	klog := `E1202 23:09:14.477532   11672 memcache.go:381] "Couldn't get current server API group list" err="dial tcp [::1]:8080: connect: connection refused"`
	errs := strings.Repeat(klog+"\n", 7) + "The connection to the server localhost:8080 was refused - did you specify the right host or port?\n"
	e := newKubectlError(errs, "fallback")
	if strings.Contains(e.msg, "memcache.go") || strings.Count(e.msg, "\n") != 0 {
		t.Fatalf("log lines kept: %q", e.msg)
	}
	if !e.offline {
		t.Fatal("an unreachable cluster must be flagged")
	}
	if e := newKubectlError("", "fallback"); e.msg != "fallback" || e.offline {
		t.Fatalf("got %+v", e)
	}
	if e := newKubectlError("Error from server (Forbidden): nope", "x"); e.offline {
		t.Fatal("a forbidden answer is not offline")
	}
}
