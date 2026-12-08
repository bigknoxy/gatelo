// Package github implements tracker.Backend on top of GitHub issues.
package github

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"gatelo/internal/tracker"
)

// DefaultAPIURL is the public GitHub API.
const DefaultAPIURL = "https://api.github.com"

// DefaultBotLogin is the login of the built-in Actions token identity.
const DefaultBotLogin = "github-actions[bot]"

var nameRe = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// Config configures a Backend.
type Config struct {
	APIURL   string // default DefaultAPIURL
	Owner    string
	Repo     string
	Token    string
	BotLogin string   // default DefaultBotLogin; compared exactly
	Labels   []string // first label is the listing filter; all are set on create
	// MaxCalls caps total HTTP requests of the Backend; 0 selects tracker.DefaultMaxCalls.
	MaxCalls int
	// Transport overrides the HTTP round tripper (tests).
	Transport http.RoundTripper
}

// Backend is a GitHub issues tracker.
type Backend struct {
	cfg    Config
	client *tracker.Client
	base   string
}

var _ tracker.Backend = (*Backend)(nil)

// New validates cfg and returns a Backend that may only talk to the APIURL host.
func New(cfg Config) (*Backend, error) {
	if cfg.APIURL == "" {
		cfg.APIURL = DefaultAPIURL
	}
	if cfg.BotLogin == "" {
		cfg.BotLogin = DefaultBotLogin
	}
	if !nameRe.MatchString(cfg.Owner) || !nameRe.MatchString(cfg.Repo) || cfg.Owner == "." || cfg.Owner == ".." || cfg.Repo == "." || cfg.Repo == ".." {
		return nil, errors.New("github: invalid owner or repo name")
	}
	u, err := url.Parse(cfg.APIURL)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, errors.New("github: invalid API URL")
	}
	cl, err := tracker.NewClient(tracker.Config{
		AllowedHosts:      []string{u.Host},
		AuthHeader:        "Authorization",
		AuthScheme:        "Bearer",
		Token:             cfg.Token,
		MaxCalls:          cfg.MaxCalls,
		AllowInsecureHTTP: u.Scheme == "http",
		Transport:         cfg.Transport,
	})
	if err != nil {
		return nil, err
	}
	return &Backend{cfg: cfg, client: cl, base: strings.TrimRight(cfg.APIURL, "/")}, nil
}

type issue struct {
	Number      int             `json:"number"`
	State       string          `json:"state"`
	Body        string          `json:"body"`
	CreatedAt   time.Time       `json:"created_at"`
	PullRequest json.RawMessage `json:"pull_request"`
	User        struct {
		Login string `json:"login"`
	} `json:"user"`
}

func (b *Backend) issuesURL() string {
	return fmt.Sprintf("%s/repos/%s/%s/issues", b.base, b.cfg.Owner, b.cfg.Repo)
}

func headers() http.Header {
	h := http.Header{}
	h.Set("Accept", "application/vnd.github+json")
	h.Set("X-GitHub-Api-Version", "2022-11-28")
	return h
}

func (b *Backend) do(ctx context.Context, method, u string, payload any) (*tracker.Response, error) {
	h := headers()
	var body []byte
	if payload != nil {
		var err error
		if body, err = json.Marshal(payload); err != nil {
			return nil, err
		}
		h.Set("Content-Type", "application/json")
	}
	resp, err := b.client.Do(ctx, method, u, h, body)
	if err != nil {
		return nil, fmt.Errorf("github: %s request failed: %w", method, err)
	}
	switch {
	case resp.Status == http.StatusUnauthorized:
		return nil, errors.New("github: authentication failed (401); check the token")
	case resp.Status == http.StatusForbidden:
		return nil, errors.New("github: access denied (403); token needs issues: write, or a rate limit was hit")
	case resp.Status < 200 || resp.Status > 299:
		return nil, fmt.Errorf("github: unexpected status %d", resp.Status)
	}
	return resp, nil
}

// List returns gatelo's issues. Item.Count is always 0: GitHub issues carry no
// occurrence count the planner relies on.
func (b *Backend) List(ctx context.Context) ([]Item, error) {
	q := url.Values{"state": {"all"}, "per_page": {"100"}}
	if len(b.cfg.Labels) > 0 {
		q.Set("labels", b.cfg.Labels[0])
	}
	next := b.issuesURL() + "?" + q.Encode()
	var out []Item
	for page := 0; next != ""; page++ {
		if page >= 1000 {
			return nil, errors.New("github: too many pages")
		}
		resp, err := b.do(ctx, http.MethodGet, next, nil)
		if err != nil {
			return nil, err
		}
		var issues []issue
		if err := json.Unmarshal(resp.Body, &issues); err != nil {
			return nil, errors.New("github: malformed issue list response")
		}
		for _, is := range issues {
			if len(is.PullRequest) > 0 && string(is.PullRequest) != "null" {
				continue
			}
			key, ok := tracker.ParseMarker(is.Body)
			if !ok {
				continue
			}
			st := tracker.StateOpen
			if is.State == "closed" {
				st = tracker.StateClosed
			}
			engine, _ := tracker.ParseEngineMarker(is.Body)
			out = append(out, Item{
				ID:           strconv.Itoa(is.Number),
				Key:          key,
				EngineID:     engine,
				State:        st,
				CreatedByBot: is.User.Login == b.cfg.BotLogin,
				Created:      is.CreatedAt,
			})
		}
		next = nextLink(resp.Header)
	}
	return out, nil
}

// Item aliases tracker.Item.
type Item = tracker.Item

var linkRe = regexp.MustCompile(`<([^>]+)>\s*;\s*rel="?next"?`)

func nextLink(h http.Header) string {
	for _, v := range h.Values("Link") {
		if m := linkRe.FindStringSubmatch(v); m != nil {
			return m[1]
		}
	}
	return ""
}

// Create opens a new issue and returns its number.
func (b *Backend) Create(ctx context.Context, key, title, body string) (string, error) {
	labels := b.cfg.Labels
	if labels == nil {
		labels = []string{}
	}
	resp, err := b.do(ctx, http.MethodPost, b.issuesURL(), map[string]any{"title": title, "body": body, "labels": labels})
	if err != nil {
		return "", err
	}
	var r struct {
		Number int `json:"number"`
	}
	if err := json.Unmarshal(resp.Body, &r); err != nil || r.Number == 0 {
		return "", errors.New("github: malformed create response")
	}
	return strconv.Itoa(r.Number), nil
}

func (b *Backend) patch(ctx context.Context, id string, payload map[string]any) error {
	if n, err := strconv.Atoi(id); err != nil || n <= 0 {
		return errors.New("github: invalid issue id")
	}
	_, err := b.do(ctx, http.MethodPatch, b.issuesURL()+"/"+id, payload)
	return err
}

// Update rewrites an issue's title and body.
func (b *Backend) Update(ctx context.Context, id, title, body string) error {
	return b.patch(ctx, id, map[string]any{"title": title, "body": body})
}

// Reopen reopens a closed issue and rewrites its title and body.
func (b *Backend) Reopen(ctx context.Context, id, title, body string) error {
	return b.patch(ctx, id, map[string]any{"state": "open", "title": title, "body": body})
}

// Close closes an issue as completed and replaces its body. An empty title
// leaves the title unchanged.
func (b *Backend) Close(ctx context.Context, id, title, body string) error {
	p := map[string]any{"state": "closed", "state_reason": "completed", "body": body}
	if title != "" {
		p["title"] = title
	}
	return b.patch(ctx, id, p)
}
