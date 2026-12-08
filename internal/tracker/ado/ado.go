// Package ado implements tracker.Backend against Azure DevOps work items
// (REST api-version 7.1). Each item carries the tag gatelo-key:<hex> and the
// hidden marker in System.Description, which is HTML.
package ado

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
	"sync"
	"time"

	"gatelo/internal/tracker"
)

const (
	apiVersion      = "7.1"
	batchSize       = 200
	keyTagPrefix    = "gatelo-key:"
	defaultType     = "Bug"
	defaultTag      = "gatelo"
	defaultReopen   = "New"
	defaultClose    = "Closed"
	engineTagPrefix = "gatelo-engine:"
	patchMediaType  = "application/json-patch+json"
)

var (
	tagRe = regexp.MustCompile(`^[A-Za-z0-9_.:-]+$`)
	keyRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

	batchFields = []string{
		"System.Id", "System.Title", "System.State", "System.Tags",
		"System.Description", "System.CreatedBy", "System.CreatedDate", "System.Rev",
	}
	closedStates = map[string]bool{"closed": true, "done": true, "resolved": true, "removed": true}
)

// Config configures a Backend.
type Config struct {
	OrgURL       string // https://dev.azure.com/<org>
	Project      string
	Token        string // sent as a Bearer token (System.AccessToken)
	BotIdentity  string // unique name or id of the identity that creates items
	AreaPath     string
	WorkItemType string   // default Bug
	Tags         []string // first tag is the list filter; default [gatelo]
	ReopenState  string   // state set on reopen; default New
	CloseState   string   // state set on close; default Closed
	MaxCalls     int      // total HTTP request cap; 0 selects tracker.DefaultMaxCalls

	Transport         http.RoundTripper
	AllowInsecureHTTP bool // tests only
	Sleep             func(ctx context.Context, d time.Duration) error
}

// ConflictError is returned when a work item changed since List read it
// (412/409 on the rev test). The next run converges.
type ConflictError struct{ ID string }

func (e *ConflictError) Error() string {
	return fmt.Sprintf("ado: work item %s changed since it was listed", e.ID)
}

// Backend is an Azure DevOps tracker.Backend.
type Backend struct {
	cfg    Config
	client *tracker.Client
	base   string // OrgURL/project, no trailing slash

	mu   sync.Mutex
	revs map[string]int
}

var _ tracker.Backend = (*Backend)(nil)

// New validates cfg and returns a Backend.
func New(cfg Config) (*Backend, error) {
	u, err := url.Parse(cfg.OrgURL)
	if err != nil || u.Host == "" || (u.Scheme != "https" && !(u.Scheme == "http" && cfg.AllowInsecureHTTP)) {
		return nil, errors.New("ado: OrgURL must be an https URL")
	}
	if strings.TrimSpace(cfg.Project) == "" {
		return nil, errors.New("ado: Project is required")
	}
	if cfg.BotIdentity == "" {
		return nil, errors.New("ado: BotIdentity is required")
	}
	if cfg.WorkItemType == "" {
		cfg.WorkItemType = defaultType
	}
	if cfg.ReopenState == "" {
		cfg.ReopenState = defaultReopen
	}
	if cfg.CloseState == "" {
		cfg.CloseState = defaultClose
	}
	if len(cfg.Tags) == 0 {
		cfg.Tags = []string{defaultTag}
	}
	for _, t := range cfg.Tags {
		if !tagRe.MatchString(t) {
			return nil, fmt.Errorf("ado: invalid tag %q", t)
		}
	}
	c, err := tracker.NewClient(tracker.Config{
		AllowedHosts:      []string{u.Host},
		AuthHeader:        "Authorization",
		AuthScheme:        "Bearer",
		Token:             cfg.Token,
		MaxCalls:          cfg.MaxCalls,
		AllowInsecureHTTP: cfg.AllowInsecureHTTP,
		Transport:         cfg.Transport,
		Sleep:             cfg.Sleep,
	})
	if err != nil {
		return nil, err
	}
	base := strings.TrimRight(u.String(), "/") + "/" + url.PathEscape(cfg.Project)
	return &Backend{cfg: cfg, client: c, base: base, revs: map[string]int{}}, nil
}

type identity struct {
	UniqueName string `json:"uniqueName"`
	ID         string `json:"id"`
}

type workItem struct {
	ID     int `json:"id"`
	Rev    int `json:"rev"`
	Fields struct {
		Title       string   `json:"System.Title"`
		State       string   `json:"System.State"`
		Tags        string   `json:"System.Tags"`
		Description string   `json:"System.Description"`
		CreatedBy   identity `json:"System.CreatedBy"`
		CreatedDate string   `json:"System.CreatedDate"`
	} `json:"fields"`
}

// do sends a request and returns the body on 2xx. Errors never include the token.
func (b *Backend) do(ctx context.Context, method, u, contentType string, payload any) ([]byte, int, error) {
	var body []byte
	h := http.Header{"Accept": {"application/json"}}
	if payload != nil {
		var err error
		if body, err = json.Marshal(payload); err != nil {
			return nil, 0, err
		}
		h.Set("Content-Type", contentType)
	}
	resp, err := b.client.Do(ctx, method, u, h, body)
	if err != nil {
		return nil, 0, err
	}
	if resp.Status < 200 || resp.Status > 299 {
		return nil, resp.Status, fmt.Errorf("ado: %s request failed with status %d", method, resp.Status)
	}
	return resp.Body, resp.Status, nil
}

func (b *Backend) api(path string) string {
	return b.base + "/_apis/" + path + "?api-version=" + apiVersion
}

func wiqlQuote(s string) string { return strings.ReplaceAll(s, "'", "''") }

// List returns every work item carrying the filter tag whose marker agrees
// with its gatelo-key tag.
func (b *Backend) List(ctx context.Context) ([]tracker.Item, error) {
	q := "SELECT [System.Id] FROM WorkItems WHERE [System.TeamProject] = @project AND [System.Tags] CONTAINS '" +
		wiqlQuote(b.cfg.Tags[0]) + "'"
	raw, _, err := b.do(ctx, http.MethodPost, b.api("wit/wiql"), "application/json", map[string]string{"query": q})
	if err != nil {
		return nil, err
	}
	var wr struct {
		WorkItems []struct {
			ID int `json:"id"`
		} `json:"workItems"`
	}
	if err := json.Unmarshal(raw, &wr); err != nil {
		return nil, errors.New("ado: malformed WIQL response")
	}
	ids := make([]int, 0, len(wr.WorkItems))
	for _, w := range wr.WorkItems {
		ids = append(ids, w.ID)
	}
	var items []tracker.Item
	for start := 0; start < len(ids); start += batchSize {
		end := min(start+batchSize, len(ids))
		raw, _, err := b.do(ctx, http.MethodPost, b.api("wit/workitemsbatch"), "application/json",
			map[string]any{"ids": ids[start:end], "fields": batchFields})
		if err != nil {
			return nil, err
		}
		var br struct {
			Value []workItem `json:"value"`
		}
		if err := json.Unmarshal(raw, &br); err != nil {
			return nil, errors.New("ado: malformed work item batch response")
		}
		for _, wi := range br.Value {
			id := strconv.Itoa(wi.ID)
			b.setRev(id, wi.Rev)
			if it, ok := b.toItem(wi, id); ok {
				items = append(items, it)
			}
		}
	}
	return items, nil
}

func (b *Backend) toItem(wi workItem, id string) (tracker.Item, bool) {
	key, ok := tracker.ParseMarker(wi.Fields.Description)
	if !ok {
		return tracker.Item{}, false
	}
	tagOK := false
	engine, _ := tracker.ParseEngineMarker(wi.Fields.Description)
	engineTag := false
	for _, t := range strings.Split(wi.Fields.Tags, ";") {
		t = strings.TrimSpace(t)
		if t == keyTagPrefix+key {
			tagOK = true
		}
		if engine != "" && t == engineTagPrefix+engine {
			engineTag = true
		}
	}
	if !engineTag {
		engine = "" // marker and tag must agree, as for the key
	}
	if !tagOK {
		return tracker.Item{}, false
	}
	state := tracker.StateOpen
	if closedStates[strings.ToLower(wi.Fields.State)] {
		state = tracker.StateClosed
	}
	created, _ := time.Parse(time.RFC3339, wi.Fields.CreatedDate)
	cb := wi.Fields.CreatedBy
	bot := b.cfg.BotIdentity
	isBot := (cb.UniqueName != "" && strings.EqualFold(cb.UniqueName, bot)) ||
		(cb.ID != "" && strings.EqualFold(cb.ID, bot))
	return tracker.Item{ID: id, Key: key, State: state, CreatedByBot: isBot, Created: created, EngineID: engine}, true
}

type patchOp struct {
	Op    string `json:"op"`
	Path  string `json:"path"`
	Value any    `json:"value"`
}

// Create makes a new work item tagged with the filter tags and gatelo-key:<key>.
func (b *Backend) Create(ctx context.Context, key, title, body string) (string, error) {
	if !keyRe.MatchString(key) {
		return "", errors.New("ado: key must be 64 lowercase hex characters")
	}
	all := append(append([]string{}, b.cfg.Tags...), keyTagPrefix+key)
	if engine, ok := tracker.ParseEngineMarker(body); ok {
		all = append(all, engineTagPrefix+engine)
	}
	tags := strings.Join(all, "; ")
	ops := []patchOp{
		{"add", "/fields/System.Title", title},
		{"add", "/fields/System.Description", body},
		{"add", "/fields/System.Tags", tags},
	}
	if b.cfg.AreaPath != "" {
		ops = append(ops, patchOp{"add", "/fields/System.AreaPath", b.cfg.AreaPath})
	}
	u := b.api("wit/workitems/$" + url.PathEscape(b.cfg.WorkItemType))
	raw, _, err := b.do(ctx, http.MethodPost, u, patchMediaType, ops)
	if err != nil {
		return "", err
	}
	var wi workItem
	if err := json.Unmarshal(raw, &wi); err != nil || wi.ID == 0 {
		return "", errors.New("ado: malformed create response")
	}
	id := strconv.Itoa(wi.ID)
	b.setRev(id, wi.Rev)
	return id, nil
}

// Update replaces title and description, guarded by the rev seen at List.
func (b *Backend) Update(ctx context.Context, id, title, body string) error {
	return b.patch(ctx, id, title, body, "")
}

// Reopen is Update plus a state change to the configured reopen state.
func (b *Backend) Reopen(ctx context.Context, id, title, body string) error {
	return b.patch(ctx, id, title, body, b.cfg.ReopenState)
}

// Close sets the configured close state and replaces the description, guarded
// by the rev seen at List. An empty title leaves the title unchanged.
func (b *Backend) Close(ctx context.Context, id, title, body string) error {
	return b.patch(ctx, id, title, body, b.cfg.CloseState)
}

func (b *Backend) patch(ctx context.Context, id, title, body, state string) error {
	if _, err := strconv.Atoi(id); err != nil {
		return errors.New("ado: invalid work item id")
	}
	rev, ok := b.getRev(id)
	if !ok {
		var err error
		if rev, err = b.fetchRev(ctx, id); err != nil {
			return err
		}
	}
	ops := []patchOp{{"test", "/rev", rev}}
	if title != "" {
		ops = append(ops, patchOp{"replace", "/fields/System.Title", title})
	}
	ops = append(ops, patchOp{"replace", "/fields/System.Description", body})
	if state != "" {
		ops = append(ops, patchOp{"replace", "/fields/System.State", state})
	}
	raw, status, err := b.do(ctx, http.MethodPatch, b.api("wit/workitems/"+id), patchMediaType, ops)
	if status == http.StatusPreconditionFailed || status == http.StatusConflict {
		b.dropRev(id)
		return &ConflictError{ID: id}
	}
	if err != nil {
		return err
	}
	var wi workItem
	if json.Unmarshal(raw, &wi) == nil && wi.Rev > 0 {
		b.setRev(id, wi.Rev)
	}
	return nil
}

func (b *Backend) fetchRev(ctx context.Context, id string) (int, error) {
	raw, _, err := b.do(ctx, http.MethodGet, b.api("wit/workitems/"+id), "", nil)
	if err != nil {
		return 0, err
	}
	var wi workItem
	if err := json.Unmarshal(raw, &wi); err != nil || wi.Rev == 0 {
		return 0, errors.New("ado: malformed work item response")
	}
	b.setRev(id, wi.Rev)
	return wi.Rev, nil
}

func (b *Backend) setRev(id string, rev int) {
	b.mu.Lock()
	b.revs[id] = rev
	b.mu.Unlock()
}

func (b *Backend) dropRev(id string) {
	b.mu.Lock()
	delete(b.revs, id)
	b.mu.Unlock()
}

func (b *Backend) getRev(id string) (int, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	r, ok := b.revs[id]
	return r, ok
}
