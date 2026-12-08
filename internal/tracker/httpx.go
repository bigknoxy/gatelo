// Package tracker provides a hardened HTTP client for issue tracker APIs.
//
// The client never logs request or response headers, never lets the token
// appear in returned errors, and refuses to talk to hosts outside an allowlist.
package tracker

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Defaults applied by NewClient for zero-valued Config fields.
const (
	DefaultTimeout      = 30 * time.Second
	DefaultMaxBodyBytes = 4 << 20
	DefaultMaxAttempts  = 3
	DefaultMaxCalls     = 100
	DefaultMaxRetryWait = 60 * time.Second
	defaultBackoff      = time.Second
	maxRedirects        = 5
)

// HostError is returned when a URL's host is not allowlisted. Nothing is sent.
type HostError struct{ Host string }

func (e *HostError) Error() string { return fmt.Sprintf("tracker: host %q is not allowlisted", e.Host) }

// CallCapError is returned when the total HTTP call cap would be exceeded.
type CallCapError struct{ Max int }

func (e *CallCapError) Error() string {
	return fmt.Sprintf("tracker: call cap of %d HTTP requests reached", e.Max)
}

// BodyTooLargeError is returned when a response body exceeds the size cap.
type BodyTooLargeError struct{ Max int64 }

func (e *BodyTooLargeError) Error() string {
	return fmt.Sprintf("tracker: response body exceeds %d bytes", e.Max)
}

// RetriesExhaustedError is returned with the last response when 429/503
// persisted through all attempts.
type RetriesExhaustedError struct{ Attempts, Status int }

func (e *RetriesExhaustedError) Error() string {
	return fmt.Sprintf("tracker: status %d persisted after %d attempts", e.Status, e.Attempts)
}

// Config configures a Client. Zero values select defaults.
type Config struct {
	// AllowedHosts lists permitted hosts ("api.github.com" or "host:port").
	AllowedHosts []string
	// AuthHeader is the header name carrying the credential (default "Authorization").
	AuthHeader string
	// AuthScheme is prefixed to the token, e.g. "Bearer" or "Basic". Empty means the
	// header value is the token alone.
	AuthScheme string
	// Token is the credential. Empty means no auth header is sent.
	Token string
	// ExtraSecrets are additional strings (e.g. an encoded form of the token) that
	// are scrubbed from errors.
	ExtraSecrets []string
	// AllowInsecureHTTP permits http:// URLs (tests only).
	AllowInsecureHTTP bool
	// RefuseRedirects makes every 3xx response an error: nothing is followed
	// and the credential is never resent.
	RefuseRedirects bool

	Timeout      time.Duration // per HTTP attempt, including body read
	MaxBodyBytes int64
	MaxAttempts  int // per Do call, for 429/503
	MaxCalls     int // total HTTP requests across the Client's lifetime, redirects included
	MaxRetryWait time.Duration

	// Sleep is injectable for tests; it must honour ctx cancellation.
	Sleep func(ctx context.Context, d time.Duration) error
	// Transport overrides the base round tripper (default http.DefaultTransport).
	Transport http.RoundTripper
}

// Response is a fully read, size-capped response.
type Response struct {
	Status int
	Header http.Header
	Body   []byte
}

// Client is a hardened HTTP client. Safe for concurrent use.
type Client struct {
	cfg     Config
	hosts   map[string]bool
	http    *http.Client
	secrets []string

	mu    sync.Mutex
	calls int
}

// NewClient validates cfg and returns a Client.
func NewClient(cfg Config) (*Client, error) {
	if len(cfg.AllowedHosts) == 0 {
		return nil, errors.New("tracker: at least one allowed host is required")
	}
	if cfg.AuthHeader == "" {
		cfg.AuthHeader = "Authorization"
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultTimeout
	}
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = DefaultMaxBodyBytes
	}
	if cfg.MaxAttempts <= 0 {
		cfg.MaxAttempts = DefaultMaxAttempts
	}
	if cfg.MaxCalls <= 0 {
		cfg.MaxCalls = DefaultMaxCalls
	}
	if cfg.MaxRetryWait <= 0 {
		cfg.MaxRetryWait = DefaultMaxRetryWait
	}
	if cfg.Sleep == nil {
		cfg.Sleep = sleepCtx
	}
	base := cfg.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	c := &Client{cfg: cfg, hosts: map[string]bool{}}
	for _, h := range cfg.AllowedHosts {
		c.hosts[strings.ToLower(h)] = true
	}
	for _, s := range append([]string{cfg.Token}, cfg.ExtraSecrets...) {
		if s != "" {
			c.secrets = append(c.secrets, s)
		}
	}
	c.http = &http.Client{
		Transport:     &countingTransport{c: c, base: base},
		CheckRedirect: c.checkRedirect,
	}
	return c, nil
}

// Calls returns the number of HTTP requests sent so far.
func (c *Client) Calls() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calls
}

func (c *Client) allowed(u *url.URL) error {
	if u.Scheme != "https" && !(u.Scheme == "http" && c.cfg.AllowInsecureHTTP) {
		return fmt.Errorf("tracker: scheme %q is not allowed", u.Scheme)
	}
	if !c.hosts[strings.ToLower(u.Host)] && !c.hosts[strings.ToLower(u.Hostname())] {
		return &HostError{Host: u.Host}
	}
	return nil
}

func (c *Client) checkRedirect(req *http.Request, via []*http.Request) error {
	if c.cfg.RefuseRedirects {
		return fmt.Errorf("tracker: redirect refused (status %d); redirects are not followed", req.Response.StatusCode)
	}
	if len(via) >= maxRedirects {
		return errors.New("tracker: too many redirects")
	}
	if err := c.allowed(req.URL); err != nil {
		return err
	}
	if !strings.EqualFold(req.URL.Host, via[0].URL.Host) {
		req.Header.Del(c.cfg.AuthHeader)
		req.Header.Del("Authorization")
		req.Header.Del("Cookie")
	}
	return nil
}

type countingTransport struct {
	c    *Client
	base http.RoundTripper
}

func (t *countingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	t.c.mu.Lock()
	if t.c.calls >= t.c.cfg.MaxCalls {
		t.c.mu.Unlock()
		return nil, &CallCapError{Max: t.c.cfg.MaxCalls}
	}
	t.c.calls++
	t.c.mu.Unlock()
	return t.base.RoundTrip(r)
}

// Do sends a request. The body is replayed on retries. Non-2xx statuses other
// than persistent 429/503 are returned as a Response with a nil error.
func (c *Client) Do(ctx context.Context, method, rawURL string, header http.Header, body []byte) (*Response, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, errors.New("tracker: invalid URL")
	}
	if err := c.allowed(u); err != nil {
		return nil, err
	}
	var last *Response
	for attempt := 1; ; attempt++ {
		resp, err := c.once(ctx, method, u.String(), header, body)
		if err != nil {
			return nil, c.redactErr(err)
		}
		if resp.Status != http.StatusTooManyRequests && resp.Status != http.StatusServiceUnavailable {
			return resp, nil
		}
		last = resp
		if attempt >= c.cfg.MaxAttempts {
			return last, &RetriesExhaustedError{Attempts: attempt, Status: resp.Status}
		}
		if err := c.cfg.Sleep(ctx, c.retryDelay(resp.Header, attempt)); err != nil {
			return nil, c.redactErr(err)
		}
	}
}

func (c *Client) once(ctx context.Context, method, rawURL string, header http.Header, body []byte) (*Response, error) {
	ctx, cancel := context.WithTimeout(ctx, c.cfg.Timeout)
	defer cancel()
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, rdr)
	if err != nil {
		return nil, err
	}
	for k, vs := range header {
		if strings.EqualFold(k, c.cfg.AuthHeader) {
			continue // credentials come only from Config
		}
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	if c.cfg.Token != "" {
		v := c.cfg.Token
		if c.cfg.AuthScheme != "" {
			v = c.cfg.AuthScheme + " " + v
		}
		req.Header.Set(c.cfg.AuthHeader, v)
	}
	res, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, c.cfg.MaxBodyBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > c.cfg.MaxBodyBytes {
		return nil, &BodyTooLargeError{Max: c.cfg.MaxBodyBytes}
	}
	return &Response{Status: res.StatusCode, Header: res.Header.Clone(), Body: data}, nil
}

func (c *Client) retryDelay(h http.Header, attempt int) time.Duration {
	d := defaultBackoff << (attempt - 1)
	if v := strings.TrimSpace(h.Get("Retry-After")); v != "" {
		if secs, err := strconv.Atoi(v); err == nil && secs >= 0 {
			d = time.Duration(secs) * time.Second
		} else if t, err := http.ParseTime(v); err == nil {
			d = time.Until(t)
		}
	}
	if d < 0 {
		d = 0
	}
	if d > c.cfg.MaxRetryWait {
		d = c.cfg.MaxRetryWait
	}
	return d
}

// redactErr returns an error of the same typed kinds but whose text has all
// secrets removed. Typed errors defined here carry no secrets and pass through.
func (c *Client) redactErr(err error) error {
	var (
		he *HostError
		ce *CallCapError
		be *BodyTooLargeError
	)
	switch {
	case errors.As(err, &ce):
		return ce
	case errors.As(err, &he):
		return he
	case errors.As(err, &be):
		return be
	case errors.Is(err, context.Canceled):
		return context.Canceled
	case errors.Is(err, context.DeadlineExceeded):
		return context.DeadlineExceeded
	}
	msg := err.Error()
	for _, s := range c.secrets {
		msg = strings.ReplaceAll(msg, s, "[REDACTED]")
	}
	return errors.New(msg)
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
