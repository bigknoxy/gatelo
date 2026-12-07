package fixcmd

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

	"gatelo/internal/scanner/config"
	"gatelo/internal/tracker"
)

// prInfo is an open or new pull request.
type prInfo struct {
	ID   string
	URL  string
	Body string
}

// prAPI is the whole surface gatelo uses on a code host: read the default
// branch, find an open PR by head branch, create a DRAFT PR, and edit the
// title and body of a PR it made. It has no merge, approve, review, vote,
// auto-merge or auto-complete call, by design (see forbiddenEndpoint).
type prAPI interface {
	DefaultBranch(ctx context.Context) (string, error)
	FindOpen(ctx context.Context, head string) (*prInfo, error)
	Create(ctx context.Context, head, base, title, body string) (*prInfo, error)
	Update(ctx context.Context, id, title, body string) error
}

// PRParams is everything needed to build a prAPI. Token is never printed.
type PRParams struct {
	Kind              string // config.KindGitHub or config.KindADO
	Token             string
	APIURL            string // github, optional
	Owner, Repo       string // github
	OrgURL, Project   string // ado
	RepoRef           string // ado: repository id or name
	RepoName          string // ado: name, for the web URL
	AllowInsecureHTTP bool   // tests only
}

// PRFactory builds a prAPI.
type PRFactory func(PRParams) (prAPI, error)

var forbiddenParts = []string{
	"/merge", "/reviews", "/review", "/approve", "/graphql", "automerge", "auto-merge", "auto_merge",
	"autocomplete", "/votes", "/vote", "/reviewers", "requested_reviewers", "/ready_for_review",
}

// forbiddenEndpoint is a last line of defence in the client: whatever the
// code above asks for, a path that merges, approves, reviews, votes or
// enables auto-merge is never sent.
func forbiddenEndpoint(method, u string) error {
	pu, err := url.Parse(u)
	if err != nil {
		return errors.New("invalid URL")
	}
	p := strings.ToLower(pu.Path)
	for _, f := range forbiddenParts {
		if strings.Contains(p, f) {
			return fmt.Errorf("refusing endpoint %s %s: gatelo never merges, approves or votes", method, pu.Path)
		}
	}
	return nil
}

type prClient struct {
	c    *tracker.Client
	kind string
}

func (p *prClient) do(ctx context.Context, method, u string, payload any) (*tracker.Response, error) {
	if err := forbiddenEndpoint(method, u); err != nil {
		return nil, err
	}
	h := http.Header{}
	h.Set("Accept", "application/json")
	var body []byte
	if payload != nil {
		var err error
		if body, err = json.Marshal(payload); err != nil {
			return nil, err
		}
		h.Set("Content-Type", "application/json")
	}
	if p.kind == config.KindGitHub {
		h.Set("Accept", "application/vnd.github+json")
		h.Set("X-GitHub-Api-Version", "2022-11-28")
	}
	resp, err := p.c.Do(ctx, method, u, h, body)
	if err != nil {
		return nil, fmt.Errorf("%s %s request failed: %w", p.kind, method, err)
	}
	switch {
	case resp.Status == http.StatusUnauthorized:
		return nil, fmt.Errorf("%s: authentication failed (401); check the token", p.kind)
	case resp.Status == http.StatusForbidden:
		return nil, fmt.Errorf("%s: access denied (403); the token needs permission to create pull requests", p.kind)
	case resp.Status < 200 || resp.Status > 299:
		return nil, fmt.Errorf("%s: %s: status %d: %s", p.kind, method, resp.Status, apiMessage(resp.Body))
	}
	return resp, nil
}

func apiMessage(b []byte) string {
	var m struct {
		Message string `json:"message"`
	}
	_ = json.Unmarshal(b, &m)
	return firstLine(m.Message)
}

func newPRClient(p PRParams, host string) (*prClient, error) {
	cl, err := tracker.NewClient(tracker.Config{
		AllowedHosts:      []string{host},
		AuthHeader:        "Authorization",
		AuthScheme:        "Bearer",
		Token:             p.Token,
		MaxCalls:          20,
		AllowInsecureHTTP: p.AllowInsecureHTTP,
	})
	if err != nil {
		return nil, err
	}
	return &prClient{c: cl, kind: p.Kind}, nil
}

// DefaultPRFactory builds the real GitHub or Azure DevOps client.
func DefaultPRFactory(p PRParams) (prAPI, error) {
	switch p.Kind {
	case config.KindGitHub:
		if p.APIURL == "" {
			p.APIURL = "https://api.github.com"
		}
		u, err := url.Parse(p.APIURL)
		if err != nil || u.Host == "" || (u.Scheme != "https" && !(u.Scheme == "http" && p.AllowInsecureHTTP)) {
			return nil, errors.New("github: invalid API URL")
		}
		nameRe := regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
		if !nameRe.MatchString(p.Owner) || !nameRe.MatchString(p.Repo) || p.Owner == ".." || p.Repo == ".." || p.Owner == "." || p.Repo == "." {
			return nil, errors.New("github: invalid owner or repo name")
		}
		c, err := newPRClient(p, u.Host)
		if err != nil {
			return nil, err
		}
		return &ghPR{c: c, base: strings.TrimRight(p.APIURL, "/") + "/repos/" + p.Owner + "/" + p.Repo, owner: p.Owner, full: p.Owner + "/" + p.Repo}, nil
	case config.KindADO:
		u, err := url.Parse(p.OrgURL)
		if err != nil || u.Host == "" || (u.Scheme != "https" && !(u.Scheme == "http" && p.AllowInsecureHTTP)) {
			return nil, errors.New("ado: OrgURL must be an https URL")
		}
		if strings.TrimSpace(p.Project) == "" || p.RepoRef == "" {
			return nil, errors.New("ado: project and repository are required")
		}
		c, err := newPRClient(p, u.Host)
		if err != nil {
			return nil, err
		}
		org := strings.TrimRight(u.String(), "/") + "/" + url.PathEscape(p.Project)
		name := p.RepoName
		if name == "" {
			name = p.RepoRef
		}
		return &adoPR{c: c, org: org, repo: org + "/_apis/git/repositories/" + url.PathEscape(p.RepoRef), web: org + "/_git/" + url.PathEscape(name)}, nil
	}
	return nil, fmt.Errorf("unknown platform %q", p.Kind)
}

// ---- GitHub ----

type ghPR struct {
	c     *prClient
	base  string // https://api/repos/o/r
	owner string
	full  string // o/r
}

type ghPull struct {
	Number  int    `json:"number"`
	HTMLURL string `json:"html_url"`
	Body    string `json:"body"`
	Head    struct {
		Ref  string `json:"ref"`
		Repo *struct {
			FullName string `json:"full_name"`
		} `json:"repo"`
	} `json:"head"`
}

func (g *ghPR) DefaultBranch(ctx context.Context) (string, error) {
	r, err := g.c.do(ctx, "GET", g.base, nil)
	if err != nil {
		return "", err
	}
	var v struct {
		DefaultBranch string `json:"default_branch"`
	}
	if err := json.Unmarshal(r.Body, &v); err != nil || v.DefaultBranch == "" {
		return "", errors.New("github: repository response has no default_branch")
	}
	return v.DefaultBranch, nil
}

func (g *ghPR) FindOpen(ctx context.Context, head string) (*prInfo, error) {
	q := url.Values{"state": {"open"}, "head": {g.owner + ":" + head}, "per_page": {"10"}}
	r, err := g.c.do(ctx, "GET", g.base+"/pulls?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	var ps []ghPull
	if err := json.Unmarshal(r.Body, &ps); err != nil {
		return nil, errors.New("github: unreadable pull request list")
	}
	for _, p := range ps {
		// Only a PR whose head is a branch of this repository counts: a fork
		// with the same owner and branch name is never refreshed.
		if p.Head.Ref == head && p.Head.Repo != nil && strings.EqualFold(p.Head.Repo.FullName, g.full) {
			return &prInfo{ID: strconv.Itoa(p.Number), URL: p.HTMLURL, Body: p.Body}, nil
		}
	}
	return nil, nil
}

func (g *ghPR) Create(ctx context.Context, head, base, title, body string) (*prInfo, error) {
	r, err := g.c.do(ctx, "POST", g.base+"/pulls", map[string]any{
		"title": title, "head": head, "base": base, "body": body, "draft": true,
	})
	if err != nil {
		return nil, err
	}
	var p ghPull
	if err := json.Unmarshal(r.Body, &p); err != nil || p.Number == 0 {
		return nil, errors.New("github: unreadable create pull request response")
	}
	return &prInfo{ID: strconv.Itoa(p.Number), URL: p.HTMLURL}, nil
}

func (g *ghPR) Update(ctx context.Context, id, title, body string) error {
	if _, err := strconv.Atoi(id); err != nil {
		return errors.New("github: invalid pull request number")
	}
	_, err := g.c.do(ctx, "PATCH", g.base+"/pulls/"+id, map[string]any{"title": title, "body": body})
	return err
}

// ---- Azure DevOps ----

type adoPR struct {
	c    *prClient
	org  string // https://dev.azure.com/org/project
	repo string // .../_apis/git/repositories/<ref>
	web  string // .../_git/<name>
}

const adoAPI = "api-version=7.1"

func (a *adoPR) DefaultBranch(ctx context.Context) (string, error) {
	r, err := a.c.do(ctx, "GET", a.repo+"?"+adoAPI, nil)
	if err != nil {
		return "", err
	}
	var v struct {
		DefaultBranch string `json:"defaultBranch"`
	}
	if err := json.Unmarshal(r.Body, &v); err != nil || !strings.HasPrefix(v.DefaultBranch, "refs/heads/") {
		return "", errors.New("ado: repository response has no default branch")
	}
	return strings.TrimPrefix(v.DefaultBranch, "refs/heads/"), nil
}

type adoPull struct {
	ID          int    `json:"pullRequestId"`
	Description string `json:"description"`
	Source      string `json:"sourceRefName"`
	ForkSource  *struct {
		Name string `json:"name"`
	} `json:"forkSource"`
}

func (a *adoPR) FindOpen(ctx context.Context, head string) (*prInfo, error) {
	q := url.Values{"searchCriteria.status": {"active"}, "searchCriteria.sourceRefName": {"refs/heads/" + head}, "api-version": {"7.1"}}
	r, err := a.c.do(ctx, "GET", a.repo+"/pullrequests?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	var v struct {
		Value []adoPull `json:"value"`
	}
	if err := json.Unmarshal(r.Body, &v); err != nil {
		return nil, errors.New("ado: unreadable pull request list")
	}
	for _, p := range v.Value {
		if p.Source == "refs/heads/"+head && p.ID > 0 && p.ForkSource == nil {
			id := strconv.Itoa(p.ID)
			return &prInfo{ID: id, URL: a.web + "/pullrequest/" + id, Body: p.Description}, nil
		}
	}
	return nil, nil
}

// Create sends isDraft true and nothing else that could complete or approve:
// no autoCompleteSetBy, no completionOptions, no reviewers.
func (a *adoPR) Create(ctx context.Context, head, base, title, body string) (*prInfo, error) {
	r, err := a.c.do(ctx, "POST", a.repo+"/pullrequests?"+adoAPI, map[string]any{
		"sourceRefName": "refs/heads/" + head, "targetRefName": "refs/heads/" + base,
		"title": title, "description": body, "isDraft": true,
	})
	if err != nil {
		return nil, err
	}
	var p adoPull
	if err := json.Unmarshal(r.Body, &p); err != nil || p.ID == 0 {
		return nil, errors.New("ado: unreadable create pull request response")
	}
	id := strconv.Itoa(p.ID)
	return &prInfo{ID: id, URL: a.web + "/pullrequest/" + id}, nil
}

func (a *adoPR) Update(ctx context.Context, id, title, body string) error {
	if _, err := strconv.Atoi(id); err != nil {
		return errors.New("ado: invalid pull request id")
	}
	_, err := a.c.do(ctx, "PATCH", a.repo+"/pullrequests/"+id+"?"+adoAPI, map[string]any{"title": title, "description": body})
	return err
}
