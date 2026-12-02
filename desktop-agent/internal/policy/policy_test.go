// Policy conformance tests protect against rollback, suffix overmatching and
// timer extension caused by repeated delivery of the same server revision.
package policy

import (
	"testing"
	"time"
)

func fixture() Snapshot {
	now := time.Now()
	expiry := now.Add(time.Minute)
	session := "session"
	return Snapshot{SchemaVersion: 1, DeviceID: "device", Version: 1, State: "ACTIVE", SessionID: &session, ServerTime: now, ExpiresAt: &expiry, TTL: 60, Rules: []Rule{{Type: "domain", Value: "youtube.com", MatchingMode: "domain_and_subdomains"}}}
}

func TestMatchingAndRollback(t *testing.T) {
	g := New("device", 0)
	s := fixture()
	if err := g.Accept(s, 0); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"youtube.com", "WWW.YouTube.COM.", "a.b.youtube.com"} {
		if !g.Blocks(name) {
			t.Errorf("not blocked: %s", name)
		}
	}
	for _, name := range []string{"notyoutube.com", "youtube.com.example", "wikipedia.org"} {
		if g.Blocks(name) {
			t.Errorf("overblocked: %s", name)
		}
	}
	s.Version = 0
	if g.Accept(s, 0) == nil {
		t.Fatal("accepted rollback")
	}
	s = fixture()
	s.DeviceID = "guest"
	if g.Accept(s, 0) == nil {
		t.Fatal("accepted guest policy")
	}
}

func TestEqualVersionCannotExtend(t *testing.T) {
	g := New("device", 0)
	s := fixture()
	s.TTL = 0
	if err := g.Accept(s, 0); err != nil {
		t.Fatal(err)
	}
	s.TTL = 60
	if err := g.Accept(s, 0); err != nil {
		t.Fatal(err)
	}
	if g.Blocks("youtube.com") {
		t.Fatal("same version extended deadline")
	}
	s.Rules[0].Value = "example.com"
	if g.Accept(s, 0) == nil {
		t.Fatal("same version changed content")
	}
}

func TestRestartAndCancellation(t *testing.T) {
	g := New("device", 4)
	if g.Blocks("youtube.com") {
		t.Fatal("reboot should fail open")
	}
	s := fixture()
	s.Version = 4
	if err := g.Accept(s, 0); err != nil {
		t.Fatal(err)
	}
	s.Version = 5
	s.State = "ENDED"
	s.TTL = 0
	s.Rules = nil
	s.ExpiresAt = nil
	if err := g.Accept(s, 0); err != nil {
		t.Fatal(err)
	}
	if g.Blocks("youtube.com") {
		t.Fatal("cancellation still blocks")
	}
}
