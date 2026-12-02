// Package policy implements the device-side contract and conservative expiry.
// It has no Windows dependencies so versioning and domain matching can be tested
// on every CI runner. Policies never inspect or store a user's browsing history.
package policy

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"
)

// Rule is one canonical ASCII domain rule or an exact Android package name.
type Rule struct {
	Type         string `json:"type"`
	Value        string `json:"value"`
	MatchingMode string `json:"matching_mode"`
}

// Snapshot is a full desired state, never a patch. TTL is generated on fetch.
type Snapshot struct {
	SchemaVersion int        `json:"schema_version"`
	DeviceID      string     `json:"device_id"`
	Version       int64      `json:"policy_version"`
	SessionID     *string    `json:"session_id"`
	State         string     `json:"state"`
	IssuedAt      time.Time  `json:"issued_at"`
	ServerTime    time.Time  `json:"server_time"`
	ExpiresAt     *time.Time `json:"expires_at"`
	TTL           int64      `json:"ttl_seconds"`
	Rules         []Rule     `json:"rules"`
}

// Guard protects the DNS handler's current policy. A process restart starts
// inactive until an authenticated fetch succeeds; the persisted version floor
// still rejects rollback. This is the documented fail-open reboot behavior.
type Guard struct {
	mu          sync.RWMutex
	DeviceID    string
	version     int64
	initialized bool
	fingerprint [32]byte
	rules       []Rule
	deadline    time.Time
}

// New restores only the highest version, never an untrustworthy reboot timer.
func New(deviceID string, version int64) *Guard { return &Guard{DeviceID: deviceID, version: version} }

// Accept validates identity, schema and rule semantics before replacing state.
// elapsed covers the entire network request, conservatively subtracting transit.
// An equal-version retry must be semantically identical and cannot extend time.
func (g *Guard) Accept(s Snapshot, elapsed time.Duration) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if s.SchemaVersion != 1 || s.DeviceID != g.DeviceID || s.Version < g.version || s.Version < 0 {
		return errors.New("unsupported schema, wrong device or stale policy")
	}
	if s.State != "ACTIVE" && s.State != "ENDED" && s.State != "INACTIVE" {
		return errors.New("unknown policy state")
	}
	if s.TTL < 0 || s.TTL > 14400 {
		return errors.New("invalid TTL")
	}
	if s.State == "ACTIVE" && (s.ExpiresAt == nil || s.SessionID == nil || s.ServerTime.IsZero()) {
		return errors.New("active policy needs expiry and session")
	}
	if s.State != "ACTIVE" && (len(s.Rules) != 0 || s.TTL != 0) {
		return errors.New("inactive policy must be empty")
	}
	for _, r := range s.Rules {
		if r.Type != "domain" || (r.MatchingMode != "exact" && r.MatchingMode != "domain_and_subdomains") || !validDomain(r.Value) {
			return errors.New("unsupported rule on Windows")
		}
	}
	// Exclude fetch-specific server_time/ttl from the immutable revision identity.
	stable, _ := json.Marshal(struct {
		State   string
		Rules   []Rule
		Expiry  *time.Time
		Session *string
	}{s.State, s.Rules, s.ExpiresAt, s.SessionID})
	fingerprint := sha256.Sum256(stable)
	if g.initialized && s.Version == g.version && fingerprint != g.fingerprint {
		return errors.New("same-version policy changed")
	}
	ttl := time.Duration(s.TTL)*time.Second - elapsed
	if s.ExpiresAt != nil {
		remaining := s.ExpiresAt.Sub(s.ServerTime) - elapsed
		if remaining < ttl {
			ttl = remaining
		}
	}
	if ttl < 0 {
		ttl = 0
	}
	deadline := time.Now().Add(ttl)
	if g.initialized && s.Version == g.version && g.deadline.Before(deadline) {
		deadline = g.deadline
	}
	g.version, g.initialized, g.fingerprint, g.deadline = s.Version, true, fingerprint, deadline
	g.rules = append([]Rule(nil), s.Rules...)
	if s.State != "ACTIVE" {
		g.rules = nil
	}
	return nil
}

// validDomain rejects malformed values instead of silently broadening a rule.
func validDomain(value string) bool {
	if len(value) > 253 || value != strings.ToLower(value) || !strings.Contains(value, ".") {
		return false
	}
	for _, label := range strings.Split(value, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, ch := range label {
			if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-') {
				return false
			}
		}
	}
	return true
}

// Blocks compares complete DNS labels, so notyoutube.com remains permitted.
func (g *Guard) Blocks(name string) bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	if !time.Now().Before(g.deadline) {
		return false
	}
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	for _, r := range g.rules {
		if name == r.Value || (r.MatchingMode == "domain_and_subdomains" && strings.HasSuffix(name, "."+r.Value)) {
			return true
		}
	}
	return false
}

// Status reports local expiry separately from the highest accepted revision.
func (g *Guard) Status() (int64, bool) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.version, len(g.rules) > 0 && time.Now().Before(g.deadline)
}

// Expire fails open after a detected wall/monotonic clock discontinuity. Keeping
// the revision identity prevents the next equal-version retry extending it.
func (g *Guard) Expire() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.deadline = time.Now()
}
