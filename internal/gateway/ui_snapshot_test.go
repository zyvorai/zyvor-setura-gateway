package gateway

import (
	"bytes"
	"testing"
)

// Only the snapshot made for lint carries secrets, and making it leaves the
// live configuration redacting.
func TestLintSnapshotIsTheOnlyUnredactedOne(t *testing.T) {
	policy := func() *AuthPolicy {
		return &AuthPolicy{APIKey: &APIKeyPolicy{Keys: []APIKeyDef{{Name: "ci", Hash: "sha256$SALT$DIGEST"}}}}
	}
	c := &Config{
		Routes:     []*Route{{NS: "a", Name: "h", Rules: []Rule{{Auth: policy()}, {}}}},
		GRPCRoutes: []*GRPCRoute{{NS: "a", Name: "g", Rules: []GRPCRule{{Auth: policy()}}}},
	}
	if got := bytes.Count(lintSnapshot(c), []byte("sha256$SALT$DIGEST")); got != 2 {
		t.Errorf("lint snapshot has the hash %d times, want 2", got)
	}
	if b := specSnapshot(c); bytes.Contains(b, []byte("DIGEST")) {
		t.Errorf("snapshot exposes the hash: %s", b)
	}
}
