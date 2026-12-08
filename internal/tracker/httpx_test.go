package tracker

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const tok = "s3cr3t-token-value"

func newTestClient(t *testing.T, mutate func(*Config), hosts ...string) (*Client, *[]time.Duration) {
	t.Helper()
	var sleeps []time.Duration
	cfg := Config{
		AllowedHosts:      hosts,
		AuthScheme:        "Bearer",
		Token:             tok,
		AllowInsecureHTTP: true,
		Sleep: func(_ context.Context, d time.Duration) error {
			sleeps = append(sleeps, d)
			return nil
		},
	}
	if mutate != nil {
		mutate(&cfg)
	}
	c, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c, &sleeps
}

func hostOf(s *httptest.Server) string { u, _ := url.Parse(s.URL); return u.Host }

func TestAuthAddedForAllowedHost(t *testing.T) {
	var got string
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("Authorization")
	}))
	defer s.Close()
	c, _ := newTestClient(t, nil, hostOf(s))
	h := http.Header{"Authorization": {"Bearer attacker"}}
	if _, err := c.Do(context.Background(), "GET", s.URL, h, nil); err != nil {
		t.Fatal(err)
	}
	if got != "Bearer "+tok {
		t.Fatalf("auth header = %q", got)
	}
}

func TestDisallowedHostFailsBeforeSend(t *testing.T) {
	var hits atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer s.Close()
	c, _ := newTestClient(t, nil, "api.example.com")
	_, err := c.Do(context.Background(), "GET", s.URL, nil, nil)
	var he *HostError
	if !errors.As(err, &he) {
		t.Fatalf("want HostError, got %v", err)
	}
	if hits.Load() != 0 || c.Calls() != 0 {
		t.Fatal("request was sent")
	}
}

func TestHTTPSchemeRejectedByDefault(t *testing.T) {
	c, err := NewClient(Config{AllowedHosts: []string{"x.test"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Do(context.Background(), "GET", "http://x.test/", nil, nil); err == nil {
		t.Fatal("expected scheme error")
	}
}

func TestCrossHostRedirectStripsAuth(t *testing.T) {
	var otherAuth, otherCookie string
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		otherAuth = r.Header.Get("Authorization")
		otherCookie = r.Header.Get("Cookie")
	}))
	defer other.Close()
	var firstAuth string
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		firstAuth = r.Header.Get("Authorization")
		http.Redirect(w, r, other.URL, http.StatusFound)
	}))
	defer first.Close()
	// 127.0.0.1:port differs by port, hence a different host.
	c, _ := newTestClient(t, nil, hostOf(first), hostOf(other))
	h := http.Header{"Cookie": {"a=b"}}
	if _, err := c.Do(context.Background(), "GET", first.URL, h, nil); err != nil {
		t.Fatal(err)
	}
	if firstAuth == "" {
		t.Fatal("first hop lacked auth")
	}
	if otherAuth != "" || otherCookie != "" {
		t.Fatalf("credentials leaked on cross-host redirect: %q %q", otherAuth, otherCookie)
	}
}

func TestSameHostRedirectKeepsAuth(t *testing.T) {
	var final string
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/a" {
			http.Redirect(w, r, "/b", http.StatusFound)
			return
		}
		final = r.Header.Get("Authorization")
	}))
	defer s.Close()
	c, _ := newTestClient(t, nil, hostOf(s))
	if _, err := c.Do(context.Background(), "GET", s.URL+"/a", nil, nil); err != nil {
		t.Fatal(err)
	}
	if final == "" {
		t.Fatal("same-host redirect dropped auth")
	}
}

func TestRedirectToDisallowedHostFails(t *testing.T) {
	var hits atomic.Int32
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer evil.Close()
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, evil.URL, http.StatusFound)
	}))
	defer first.Close()
	c, _ := newTestClient(t, nil, hostOf(first))
	_, err := c.Do(context.Background(), "GET", first.URL, nil, nil)
	var he *HostError
	if !errors.As(err, &he) {
		t.Fatalf("want HostError, got %v", err)
	}
	if hits.Load() != 0 {
		t.Fatal("redirect target was contacted")
	}
}

func TestRetryAfterSeconds(t *testing.T) {
	var n atomic.Int32
	var bodies []string
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b := make([]byte, 16)
		k, _ := r.Body.Read(b)
		bodies = append(bodies, string(b[:k]))
		if n.Add(1) < 3 {
			w.Header().Set("Retry-After", "7")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.Write([]byte("ok"))
	}))
	defer s.Close()
	c, sleeps := newTestClient(t, nil, hostOf(s))
	resp, err := c.Do(context.Background(), "POST", s.URL, nil, []byte("payload"))
	if err != nil {
		t.Fatal(err)
	}
	if string(resp.Body) != "ok" || n.Load() != 3 {
		t.Fatalf("body=%q calls=%d", resp.Body, n.Load())
	}
	if len(*sleeps) != 2 || (*sleeps)[0] != 7*time.Second {
		t.Fatalf("sleeps = %v", *sleeps)
	}
	for _, b := range bodies {
		if b != "payload" {
			t.Fatalf("body not replayed: %v", bodies)
		}
	}
}

func TestRetryAfterHTTPDateAndClamp(t *testing.T) {
	var n atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n.Add(1) == 1 {
			w.Header().Set("Retry-After", time.Now().Add(time.Hour).UTC().Format(http.TimeFormat))
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	defer s.Close()
	c, sleeps := newTestClient(t, func(c *Config) { c.MaxRetryWait = 5 * time.Second }, hostOf(s))
	if _, err := c.Do(context.Background(), "GET", s.URL, nil, nil); err != nil {
		t.Fatal(err)
	}
	if len(*sleeps) != 1 || (*sleeps)[0] != 5*time.Second {
		t.Fatalf("sleeps = %v", *sleeps)
	}
}

func TestRetryAttemptsBounded(t *testing.T) {
	var n atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer s.Close()
	c, _ := newTestClient(t, func(c *Config) { c.MaxAttempts = 2 }, hostOf(s))
	resp, err := c.Do(context.Background(), "GET", s.URL, nil, nil)
	var re *RetriesExhaustedError
	if !errors.As(err, &re) || resp == nil || resp.Status != 429 {
		t.Fatalf("resp=%v err=%v", resp, err)
	}
	if n.Load() != 2 {
		t.Fatalf("attempts = %d", n.Load())
	}
}

func TestCallCap(t *testing.T) {
	var n atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { n.Add(1) }))
	defer s.Close()
	c, _ := newTestClient(t, func(c *Config) { c.MaxCalls = 2 }, hostOf(s))
	for i := 0; i < 2; i++ {
		if _, err := c.Do(context.Background(), "GET", s.URL, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	_, err := c.Do(context.Background(), "GET", s.URL, nil, nil)
	var ce *CallCapError
	if !errors.As(err, &ce) || ce.Max != 2 {
		t.Fatalf("want CallCapError, got %v", err)
	}
	if n.Load() != 2 {
		t.Fatalf("server saw %d calls", n.Load())
	}
}

func TestCallCapCountsRetries(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer s.Close()
	c, _ := newTestClient(t, func(c *Config) { c.MaxCalls = 2; c.MaxAttempts = 5 }, hostOf(s))
	_, err := c.Do(context.Background(), "GET", s.URL, nil, nil)
	var ce *CallCapError
	if !errors.As(err, &ce) {
		t.Fatalf("want CallCapError, got %v", err)
	}
}

func TestBodySizeCap(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(strings.Repeat("x", 11)))
	}))
	defer s.Close()
	c, _ := newTestClient(t, func(c *Config) { c.MaxBodyBytes = 10 }, hostOf(s))
	_, err := c.Do(context.Background(), "GET", s.URL, nil, nil)
	var be *BodyTooLargeError
	if !errors.As(err, &be) {
		t.Fatalf("want BodyTooLargeError, got %v", err)
	}
	// Exactly at the cap is fine.
	s2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(strings.Repeat("x", 10)))
	}))
	defer s2.Close()
	c2, _ := newTestClient(t, func(c *Config) { c.MaxBodyBytes = 10 }, hostOf(s2))
	if _, err := c2.Do(context.Background(), "GET", s2.URL, nil, nil); err != nil {
		t.Fatal(err)
	}
}

func TestTimeout(t *testing.T) {
	release := make(chan struct{})
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer s.Close()
	defer close(release)
	c, _ := newTestClient(t, func(c *Config) { c.Timeout = 50 * time.Millisecond }, hostOf(s))
	if _, err := c.Do(context.Background(), "GET", s.URL, nil, nil); err == nil {
		t.Fatal("expected timeout")
	}
}

func TestTokenAbsentFromErrors(t *testing.T) {
	// Transport that fails with an error echoing the credential.
	c, _ := newTestClient(t, func(c *Config) {
		c.ExtraSecrets = []string{"b64-of-token"}
		c.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return nil, errors.New("dial failed with " + r.Header.Get("Authorization") + " and b64-of-token")
		})
	}, "api.example.com")
	_, err := c.Do(context.Background(), "GET", "http://api.example.com/x", nil, nil)
	if err == nil {
		t.Fatal("expected error")
	}
	for _, s := range []string{tok, "b64-of-token"} {
		if strings.Contains(err.Error(), s) {
			t.Fatalf("error leaks secret: %v", err)
		}
	}
	if !strings.Contains(err.Error(), "[REDACTED]") {
		t.Fatalf("expected redaction marker: %v", err)
	}
	// Typed error strings are clean too.
	for _, e := range []error{&HostError{Host: "h"}, &CallCapError{Max: 1}, &BodyTooLargeError{Max: 1}, &RetriesExhaustedError{Attempts: 1, Status: 429}} {
		if strings.Contains(e.Error(), tok) {
			t.Fatal("typed error leaks token")
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestNewClientRequiresHosts(t *testing.T) {
	if _, err := NewClient(Config{}); err == nil {
		t.Fatal("expected error")
	}
}
