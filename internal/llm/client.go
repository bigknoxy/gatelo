// Package llm is a minimal OpenAI-compatible chat-completions client for the
// opt-in `gatelo fix` patch fallback. It talks to exactly one https host (the
// configured endpoint), takes the key only from the caller, sends nothing but
// the messages it is given, and treats every cap as a hard error: it never
// truncates a prompt or a response.
package llm

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"gatelo/internal/tracker"
)

// API styles.
const (
	StyleAzure  = "azure"
	StyleOpenAI = "openai"
)

// Config configures a Client. Key is the credential, read by the caller from
// its environment; it is never logged and never part of an error.
type Config struct {
	Endpoint   string // https://host, no path
	Style      string // StyleAzure or StyleOpenAI
	Deployment string // Azure deployment, or the model name for the openai style
	APIVersion string // Azure api-version
	Key        string

	MaxRequests         int
	MaxPromptTokens     int // estimated as chars/4
	MaxCompletionTokens int
	Timeout             time.Duration

	// Test hooks.
	AllowInsecureHTTP bool
	Transport         http.RoundTripper
}

// Hard errors. All are returned before anything is sent, or instead of using a response.
var (
	ErrRequestCap       = errors.New("llm: max_requests_per_run reached")
	ErrPromptTooLarge   = errors.New("llm: prompt exceeds max_prompt_tokens")
	ErrCompletionCap    = errors.New("llm: response exceeds max_completion_tokens")
	ErrEmptyResponse    = errors.New("llm: response has no content")
	ErrUnexpectedStatus = errors.New("llm: unexpected HTTP status")
)

// StatusError is a non-2xx reply. It matches ErrUnexpectedStatus.
type StatusError struct{ Code int }

func (e *StatusError) Error() string   { return fmt.Sprintf("%s: %d", ErrUnexpectedStatus, e.Code) }
func (e *StatusError) Is(t error) bool { return t == ErrUnexpectedStatus }

// IsEndpointFatal reports whether err says every further request would fail
// the same way: the key or deployment is refused (401, 403, 404) or the
// endpoint answered with a redirect, which is never followed.
func IsEndpointFatal(err error) bool {
	var se *StatusError
	if errors.As(err, &se) {
		return se.Code == 401 || se.Code == 403 || se.Code == 404
	}
	return err != nil && strings.Contains(err.Error(), "redirect refused")
}

// IsCap reports whether err is one of the cap errors.
func IsCap(err error) bool {
	return errors.Is(err, ErrRequestCap) || errors.Is(err, ErrPromptTooLarge) || errors.Is(err, ErrCompletionCap)
}

// Usage is the token accounting of one request.
type Usage struct {
	PromptTokens     int `json:"prompt_tokens"`
	CompletionTokens int `json:"completion_tokens"`
	TotalTokens      int `json:"total_tokens"`
}

// Result is one completed request. The bodies are not kept beyond Content;
// only their hashes are meant for the audit record.
type Result struct {
	Content        string
	Model          string // as reported by the endpoint, else the configured one
	Usage          Usage
	PromptSHA256   string
	ResponseSHA256 string
}

// Client sends at most Config.MaxRequests requests.
type Client struct {
	cfg  Config
	http *tracker.Client
	url  string
	used int
}

var (
	nameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,79}$`)
	verRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,39}$`)
)

// New validates cfg. The endpoint must be https (http only with
// AllowInsecureHTTP, for tests) and its host becomes the whole allowlist.
func New(cfg Config) (*Client, error) {
	u, err := url.Parse(cfg.Endpoint)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, errors.New("llm: endpoint must be a URL with a host and no credentials, path or query")
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && cfg.AllowInsecureHTTP) {
		return nil, errors.New("llm: endpoint must use https")
	}
	if cfg.Key == "" {
		return nil, errors.New("llm: no API key")
	}
	if !nameRe.MatchString(cfg.Deployment) {
		return nil, errors.New("llm: invalid deployment or model name")
	}
	if cfg.MaxRequests < 1 || cfg.MaxPromptTokens < 1 || cfg.MaxCompletionTokens < 1 {
		return nil, errors.New("llm: caps must be positive")
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 60 * time.Second
	}
	tc := tracker.Config{
		AllowedHosts:      []string{strings.ToLower(u.Host)},
		Token:             cfg.Key,
		Timeout:           cfg.Timeout,
		MaxBodyBytes:      4 << 20,
		MaxAttempts:       1, // no retries: every request counts against the cap
		MaxCalls:          cfg.MaxRequests,
		AllowInsecureHTTP: cfg.AllowInsecureHTTP,
		RefuseRedirects:   true, // the request carries source and the key; never follow
		Transport:         cfg.Transport,
	}
	var target string
	switch cfg.Style {
	case StyleAzure:
		if !verRe.MatchString(cfg.APIVersion) {
			return nil, errors.New("llm: invalid api-version")
		}
		tc.AuthHeader = "api-key"
		target = fmt.Sprintf("%s://%s/openai/deployments/%s/chat/completions?api-version=%s", u.Scheme, u.Host,
			url.PathEscape(cfg.Deployment), url.QueryEscape(cfg.APIVersion))
	case StyleOpenAI:
		tc.AuthHeader, tc.AuthScheme = "Authorization", "Bearer"
		target = fmt.Sprintf("%s://%s/v1/chat/completions", u.Scheme, u.Host)
	default:
		return nil, errors.New("llm: api style must be azure or openai")
	}
	hc, err := tracker.NewClient(tc)
	if err != nil {
		return nil, err
	}
	return &Client{cfg: cfg, http: hc, url: target}, nil
}

// Host is the single host this client contacts.
func (c *Client) Host() string {
	u, _ := url.Parse(c.cfg.Endpoint)
	return u.Host
}

// Deployment is the configured deployment or model name.
func (c *Client) Deployment() string { return c.cfg.Deployment }

// Requests is the number of requests started so far.
func (c *Client) Requests() int { return c.used }

// EstimateTokens is the prompt size estimate: characters divided by four, rounded up.
func EstimateTokens(parts ...string) int {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	return (n + 3) / 4
}

type message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatRequest struct {
	Model       string    `json:"model,omitempty"`
	Messages    []message `json:"messages"`
	Temperature float64   `json:"temperature"`
	MaxTokens   int       `json:"max_tokens"`
	Stream      bool      `json:"stream"`
}

type chatResponse struct {
	Model   string `json:"model"`
	Choices []struct {
		FinishReason string  `json:"finish_reason"`
		Message      message `json:"message"`
	} `json:"choices"`
	Usage Usage `json:"usage"`
}

// Complete sends one system and one user message at temperature 0 and returns
// the reply. It fails, sending nothing, when the request or prompt cap would
// be exceeded; it fails, discarding the reply, when the reply is cut off or
// over the completion cap.
func (c *Client) Complete(ctx context.Context, system, user string) (Result, error) {
	if c.used >= c.cfg.MaxRequests {
		return Result{}, ErrRequestCap
	}
	if EstimateTokens(system, user) > c.cfg.MaxPromptTokens {
		return Result{}, ErrPromptTooLarge
	}
	req := chatRequest{Messages: []message{{"system", system}, {"user", user}}, MaxTokens: c.cfg.MaxCompletionTokens}
	if c.cfg.Style == StyleOpenAI {
		req.Model = c.cfg.Deployment
	}
	body, err := json.Marshal(req)
	if err != nil {
		return Result{}, err
	}
	res := Result{PromptSHA256: sum(body)}
	c.used++
	h := http.Header{"Content-Type": {"application/json"}, "Accept": {"application/json"}}
	resp, err := c.http.Do(ctx, http.MethodPost, c.url, h, body)
	if err != nil {
		return res, fmt.Errorf("llm: request failed: %w", err)
	}
	res.ResponseSHA256 = sum(resp.Body)
	if resp.Status < 200 || resp.Status > 299 {
		return res, &StatusError{Code: resp.Status}
	}
	var cr chatResponse
	if err := json.Unmarshal(resp.Body, &cr); err != nil || len(cr.Choices) == 0 {
		return res, errors.New("llm: response is not a chat completion")
	}
	ch := cr.Choices[0]
	res.Content, res.Model, res.Usage = ch.Message.Content, cr.Model, cr.Usage
	if res.Model == "" {
		res.Model = c.cfg.Deployment
	}
	if res.Usage.TotalTokens == 0 {
		res.Usage.TotalTokens = res.Usage.PromptTokens + res.Usage.CompletionTokens
	}
	if ch.FinishReason == "length" || res.Usage.CompletionTokens > c.cfg.MaxCompletionTokens ||
		EstimateTokens(res.Content) > c.cfg.MaxCompletionTokens+c.cfg.MaxCompletionTokens/2 {
		res.Content = ""
		return res, ErrCompletionCap
	}
	if strings.TrimSpace(res.Content) == "" {
		return res, ErrEmptyResponse
	}
	return res, nil
}

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
