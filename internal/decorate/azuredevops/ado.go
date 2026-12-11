// Package azuredevops posts a gate report as a pull request status and a
// summary thread.
package azuredevops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"gatelo/internal/decorate"
	"gatelo/internal/decorate/mdsafe"
	"gatelo/internal/scanner/gate"
	"gatelo/internal/tracker"
)

const (
	apiVersion     = "?api-version=7.1"
	genre          = "gatelo"
	statusName     = "gate"
	maxDescription = 256
	textComment    = 1
	maxPages       = 50
)

// Doer sends one request. *tracker.Client is one.
type Doer interface {
	Do(ctx context.Context, method, url string, h http.Header, body []byte) (*tracker.Response, error)
}

// ErrFork means nothing was posted because the pull request comes from a fork.
var ErrFork = errors.New("pull request from a fork: its token cannot write to the pull request")

// NewClient returns a client that talks to the collection host of e only.
func NewClient(e Env) (*tracker.Client, error) {
	u, err := url.Parse(e.CollectionURI)
	if err != nil {
		return nil, errors.New("invalid collection URI")
	}
	return tracker.NewClient(tracker.Config{
		AllowedHosts:    []string{u.Host},
		AuthScheme:      "Bearer",
		Token:           e.Token,
		RefuseRedirects: true,
	})
}

type statusContext struct {
	Genre string `json:"genre"`
	Name  string `json:"name"`
}

type status struct {
	State       string        `json:"state"`
	Description string        `json:"description"`
	TargetURL   string        `json:"targetUrl,omitempty"`
	IterationID int           `json:"iterationId"`
	Context     statusContext `json:"context"`
}

type comment struct {
	ParentCommentID int    `json:"parentCommentId"`
	Content         string `json:"content"`
	CommentType     int    `json:"commentType"`
}

type newThread struct {
	Comments []comment `json:"comments"`
	Status   string    `json:"status"`
}

type thread struct {
	ID        int  `json:"id"`
	IsDeleted bool `json:"isDeleted"`
	Comments  []struct {
		ID     int `json:"id"`
		Author struct {
			ID string `json:"id"`
		} `json:"author"`
		Content   string `json:"content"`
		IsDeleted bool   `json:"isDeleted"`
	} `json:"comments"`
}

// Decorate posts the gate status on the iteration that was scanned, then
// creates or updates the summary thread. The report is rendered before the
// first request, and without a matching iteration nothing is posted: a status
// on the whole pull request would survive a later push.
func Decorate(ctx context.Context, d Doer, e Env, r *decorate.Report, mode decorate.Mode) error {
	if e.Fork {
		return ErrFork
	}
	summary, err := decorate.Summary(r, decorate.SummaryOptions{Dialect: mdsafe.ADO, Mode: mode})
	if err != nil {
		return err
	}
	pr := e.CollectionURI + e.ProjectID + "/_apis/git/repositories/" + e.RepositoryID +
		"/pullRequests/" + strconv.Itoa(e.PullRequest)

	scanned, latest, err := iterations(ctx, d, pr, e.SourceCommit)
	if err != nil {
		return fmt.Errorf("read pull request iterations: %w", err)
	}
	s := status{State: "failed", Description: describe(r), IterationID: scanned,
		Context: statusContext{Genre: genre, Name: statusName}}
	threadStatus := "active"
	if r.Gate.Status == gate.Passed {
		s.State, threadStatus = "succeeded", "closed"
	}
	if e.BuildID > 0 {
		s.TargetURL = e.CollectionURI + e.ProjectID + "/_build/results?buildId=" + strconv.Itoa(e.BuildID)
	}
	err = call(ctx, d, http.MethodPost, pr+"/iterations/"+strconv.Itoa(scanned)+"/statuses"+apiVersion, s, nil)
	if err != nil {
		return fmt.Errorf("post pull request status: %w", err)
	}
	// A build of an older push must not overwrite the summary of a newer one.
	if scanned != latest {
		return nil
	}
	if err := upsertThread(ctx, d, e, pr, summary, threadStatus); err != nil {
		return fmt.Errorf("post summary thread: %w", err)
	}
	return nil
}

// iterations returns the newest iteration of commit and the newest of all.
func iterations(ctx context.Context, d Doer, pr, commit string) (scanned, latest int, err error) {
	var items []struct {
		ID              int `json:"id"`
		SourceRefCommit struct {
			CommitID string `json:"commitId"`
		} `json:"sourceRefCommit"`
	}
	if err := list(ctx, d, pr+"/iterations"+apiVersion, &items); err != nil {
		return 0, 0, err
	}
	for _, it := range items {
		latest = max(latest, it.ID)
		if strings.EqualFold(it.SourceRefCommit.CommitID, commit) {
			scanned = max(scanned, it.ID)
		}
	}
	if scanned <= 0 {
		return 0, 0, errors.New("no iteration has the commit of this build")
	}
	return scanned, latest, nil
}

// upsertThread updates the thread whose first comment carries the marker and
// was written by this token; anyone can type the marker.
func upsertThread(ctx context.Context, d Doer, e Env, pr, summary, threadStatus string) error {
	// connectionData is only published as a preview API, so no version is asked.
	var connection struct {
		User struct {
			ID string `json:"id"`
		} `json:"authenticatedUser"`
	}
	if err := call(ctx, d, http.MethodGet, e.CollectionURI+"_apis/connectionData", nil, &connection); err != nil {
		return err
	}
	if connection.User.ID == "" {
		return errors.New("the token has no identity")
	}
	var threads []thread
	if err := list(ctx, d, pr+"/threads"+apiVersion, &threads); err != nil {
		return err
	}
	for _, t := range threads {
		if t.IsDeleted || len(t.Comments) == 0 {
			continue
		}
		first := t.Comments[0]
		if first.IsDeleted || !strings.EqualFold(first.Author.ID, connection.User.ID) ||
			!strings.HasPrefix(first.Content, decorate.Marker) {
			continue
		}
		url := pr + "/threads/" + strconv.Itoa(t.ID)
		content := map[string]string{"content": summary}
		err := call(ctx, d, http.MethodPatch, url+"/comments/"+strconv.Itoa(first.ID)+apiVersion, content, nil)
		if err != nil {
			return err
		}
		return call(ctx, d, http.MethodPatch, url+apiVersion, map[string]string{"status": threadStatus}, nil)
	}
	return call(ctx, d, http.MethodPost, pr+"/threads"+apiVersion, newThread{
		Comments: []comment{{Content: summary, CommentType: textComment}},
		Status:   threadStatus,
	}, nil)
}

// describe is shown as plain text, so it is built from our own words and counts.
func describe(r *decorate.Report) string {
	if r.Gate.Status == gate.Passed {
		return "Quality gate passed"
	}
	return mdsafe.Plain("Quality gate failed: "+strconv.Itoa(len(r.Findings))+" findings in new code", maxDescription)
}

// send marshals in when present and performs the request.
func send(ctx context.Context, d Doer, method, url string, in any) (*tracker.Response, error) {
	var body []byte
	h := http.Header{"Accept": {"application/json"}, "User-Agent": {"gatelo"}}
	if in != nil {
		data, err := json.Marshal(in)
		if err != nil {
			return nil, err
		}
		body = data
		h.Set("Content-Type", "application/json")
	}
	return d.Do(ctx, method, url, h, body)
}

// check turns a non-success response into an error. A body never goes into an
// error: it is not ours.
func check(resp *tracker.Response) error {
	switch resp.Status {
	case http.StatusOK:
		return nil
	case http.StatusNonAuthoritativeInfo, http.StatusUnauthorized, http.StatusForbidden:
		// 203 is the sign-in page that a refused token gets.
		return fmt.Errorf("HTTP %d: give the build service identity of the project the permission "+
			`"Contribute to pull requests" on the repository`, resp.Status)
	default:
		return fmt.Errorf("HTTP %d", resp.Status)
	}
}

// call sends in as JSON and decodes the answer into out; either may be nil. A
// response body never goes into an error: it is not ours.
func call(ctx context.Context, d Doer, method, url string, in, out any) error {
	resp, err := send(ctx, d, method, url, in)
	if err != nil {
		return err
	}
	if err := check(resp); err != nil {
		return err
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(resp.Body, out); err != nil {
		return errors.New("the response is not the expected JSON")
	}
	return nil
}

// pageURL adds the continuation token to a list URL that already carries
// api-version, as the continuationToken query parameter.
func pageURL(base, token string) string {
	if token == "" {
		return base
	}
	return base + "&continuationToken=" + url.QueryEscape(token)
}

// list GETs base and follows the x-ms-continuationtoken response header until it
// is absent, decoding each page's value array into out. It fails closed: more
// than maxPages pages is an error and out is not returned.
func list[T any](ctx context.Context, d Doer, base string, out *[]T) error {
	token := ""
	for page := 1; ; page++ {
		resp, err := send(ctx, d, http.MethodGet, pageURL(base, token), nil)
		if err != nil {
			return err
		}
		if err := check(resp); err != nil {
			return err
		}
		var value struct {
			Items []T `json:"value"`
		}
		if err := json.Unmarshal(resp.Body, &value); err != nil {
			return errors.New("the response is not the expected JSON")
		}
		*out = append(*out, value.Items...)
		token = strings.TrimSpace(resp.Header.Get("x-ms-continuationtoken"))
		if token == "" {
			return nil
		}
		if page == maxPages {
			return fmt.Errorf("continuation cap of %d pages exceeded", maxPages)
		}
	}
}
