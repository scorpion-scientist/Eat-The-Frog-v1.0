// Package agent connects authenticated desired policies to local enforcement.
// Network polling is separate from the one-second expiry loop: a disconnected
// backend can never hold DNS settings past a local session deadline.
package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/scorpion-scientist/Eat-The-Frog-v1.0/desktop-agent/internal/platform"
	"github.com/scorpion-scientist/Eat-The-Frog-v1.0/desktop-agent/internal/policy"
	"github.com/scorpion-scientist/Eat-The-Frog-v1.0/desktop-agent/internal/resolver"
)

// Config never persists a plaintext credential. ProtectedToken is a DPAPI blob.
type Config struct {
	API            string           `json:"api"`
	DeviceID       string           `json:"device_id"`
	ProtectedToken []byte           `json:"protected_token"`
	Version        int64            `json:"version"`
	Policy         *policy.Snapshot `json:"last_policy,omitempty"`
}

// Client uses standard TLS validation and bounded, uncached responses. Redirects
// are disabled so bearer credentials cannot be redirected to another origin.
type Client struct {
	Base, Token string
	HTTP        *http.Client
}

func NewClient(base, token string) (*Client, error) {
	u, err := url.Parse(base)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("invalid API URL")
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && (u.Hostname() == "127.0.0.1" || u.Hostname() == "localhost" || u.Hostname() == "::1")) {
		return nil, errors.New("API requires HTTPS; HTTP is limited to loopback development")
	}
	return &Client{strings.TrimRight(base, "/"), token, &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

// Request keeps secrets out of error messages and limits server payload size.
func (c *Client) Request(ctx context.Context, method, path string, body, result any) error {
	var input io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		input = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.Base+path, input)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	response, err := c.HTTP.Do(req)
	if err != nil {
		return errors.New("API connection failed")
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("API returned HTTP %d", response.StatusCode)
	}
	if result != nil {
		return json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(result)
	}
	return nil
}

// Enroll exchanges one short-lived pairing token and immediately protects the
// returned device credential. Run from an elevated shell after ACL setup.
func Enroll(base, name, token, dir string) error {
	path := filepath.Join(dir, "device.json")
	if _, err := os.Stat(path); err == nil {
		return errors.New("already enrolled; revoke and remove old enrollment first")
	}
	client, err := NewClient(base, "")
	if err != nil {
		return err
	}
	var response struct {
		ID    string `json:"device_id"`
		Token string `json:"device_token"`
	}
	if err = client.Request(context.Background(), "POST", "/v1/devices/enroll", map[string]string{"token": token, "platform": "windows", "name": name}, &response); err != nil {
		return err
	}
	encrypted, err := platform.Protect([]byte(response.Token))
	if err != nil {
		return err
	}
	return platform.WriteJSON(path, Config{API: base, DeviceID: response.ID, ProtectedToken: encrypted})
}

type fetched struct {
	snapshot policy.Snapshot
	elapsed  time.Duration
	err      error
}

// Run owns resolver lifetime. Every exit path attempts journal restoration. If
// restoration fails the journal survives for the independent watchdog/manual
// recovery; it is never overwritten by a fresh capture.
func Run(dir string) error {
	var config Config
	if err := platform.ReadJSON(filepath.Join(dir, "device.json"), &config); err != nil {
		return err
	}
	secret, err := platform.Unprotect(config.ProtectedToken)
	if err != nil {
		return err
	}
	client, err := NewClient(config.API, string(secret))
	if err != nil {
		return err
	}
	guard := policy.New(config.DeviceID, config.Version)
	if _, err = platform.DNS("restore", dir); err != nil {
		return err
	}
	var proxy *resolver.Proxy
	restore := func() error {
		if proxy == nil {
			if _, err := os.Stat(filepath.Join(dir, "dns-journal.json")); os.IsNotExist(err) {
				return nil
			}
		}
		_, err := platform.DNS("restore", dir)
		// Keep the proxy alive when restoration fails to preserve DNS connectivity.
		if err == nil && proxy != nil {
			proxy.Close()
			proxy = nil
		}
		return err
	}
	defer func() {
		_ = restore()
		if proxy != nil {
			proxy.Close()
		}
	}()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	updates := make(chan fetched, 1)
	go func() {
		backoff := 5 * time.Second
		for {
			var snapshot policy.Snapshot
			began := time.Now()
			err := client.Request(ctx, "GET", "/v1/devices/me/policy", nil, &snapshot)
			select {
			case updates <- fetched{snapshot, time.Since(began), err}:
			case <-ctx.Done():
				return
			}
			if err != nil {
				backoff *= 2
				if backoff > 60*time.Second {
					backoff = 60 * time.Second
				}
			} else {
				backoff = 5 * time.Second
			}
			select {
			case <-time.After(backoff):
			case <-ctx.Done():
				return
			}
		}
	}()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	healthTick := 0
	networkStatus := "inactive"
	probeStatus := "unknown"
	var pending *policy.Snapshot
	probeDomain := ""
	lastTick := time.Now()
	report := func(snapshot policy.Snapshot) {
		version, active := guard.Status()
		status := "applied"
		message := ""
		if active && networkStatus != "active" {
			status = "failed"
			message = "Local DNS enforcement unavailable; settings restored where possible"
		}
		// ACK failure will be retried after the next fetch of this same revision.
		go func(v int64, s, m string) {
			_ = client.Request(ctx, "POST", "/v1/devices/me/ack", map[string]any{"policy_version": v, "status": s, "error": m}, nil)
		}(version, status, message)
	}
	for {
		select {
		case <-platform.Done():
			return restore()
		case update := <-updates:
			if update.err == nil {
				if err := guard.Accept(update.snapshot, update.elapsed); err == nil {
					config.Version, _ = guard.Status()
					config.Policy = &update.snapshot
					if err := platform.WriteJSON(filepath.Join(dir, "device.json"), config); err != nil {
						return err
					}
					snapshot := update.snapshot
					pending = &snapshot
					probeDomain = ""
					for _, rule := range snapshot.Rules {
						if rule.Type == "domain" {
							probeDomain = rule.Value
							break
						}
					}
				}
			}
		case <-tick.C:
			current := time.Now()
			if current.UnixNano()-lastTick.UnixNano()-current.Sub(lastTick).Nanoseconds() > int64(5*time.Second) {
				guard.Expire()
			}
			lastTick = current
			healthTick++
			_, active := guard.Status()
			if !active {
				if err := restore(); err != nil {
					networkStatus = "degraded"
				} else {
					networkStatus = "inactive"
				}
				probeStatus = "unknown"
			} else if proxy == nil {
				upstreams, err := platform.DNS("capture", dir)
				if err == nil {
					candidate := &resolver.Proxy{Rules: guard, Upstreams: upstreams}
					err = candidate.Start("53")
					if err == nil {
						proxy = candidate
						_, err = platform.DNS("apply", dir)
					}
				}
				if err != nil {
					_ = restore()
					networkStatus = "degraded"
				} else {
					networkStatus = "active"
				}
			}
			if active && proxy != nil && healthTick%5 == 0 {
				if _, err := platform.DNS("check", dir); err != nil {
					_ = restore()
					networkStatus = "degraded"
				}
			}
			// The watchdog also detects DNS hangs, not just process death.
			if active && proxy != nil {
				probeName := probeDomain
				if probeName != "" {
					if err := resolver.Probe(ctx, probeName); err != nil {
						probeStatus = "failed"
						networkStatus = "degraded"
						_ = restore()
					} else {
						probeStatus = "passed"
					}
				}
			}
			if err := platform.WriteJSON(filepath.Join(dir, "alive.json"), map[string]int64{"unix": time.Now().Unix()}); err != nil {
				return err
			}
			if pending != nil {
				report(*pending)
				pending = nil
			}
			if healthTick%15 == 0 {
				version, _ := guard.Status()
				// Heartbeats run outside the expiry loop so a stalled API cannot postpone
				// restoration. The HTTP client's fixed timeout bounds their lifetime.
				go func(v int64, n, p string) {
					_ = client.Request(ctx, "POST", "/v1/devices/me/heartbeat", map[string]any{"applied_version": v, "app_status": "unsupported", "network_status": n, "dns_probe": p}, nil)
				}(version, networkStatus, probeStatus)
			}
		}
	}
}

// Watchdog is installed as an independent service and startup recovery task.
// The DNS adapter rechecks freshness while holding its machine-wide mutex.
func Watchdog(dir string) error {
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-platform.Done():
			return nil
		case <-tick.C:
			_, _ = platform.DNS("recover", dir)
		}
	}
}
