// Package github posts a gate report as a check run with annotations.
package github

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"time"

	"gatelo/internal/decorate"
	"gatelo/internal/decorate/mdsafe"
	"gatelo/internal/scanner/gate"
	"gatelo/internal/scanner/model"
	"gatelo/internal/tracker"
)

const (
	checkName      = "gatelo/gate"
	batchSize      = 50 // GitHub's cap per request
	maxAnnotations = 1000
	maxMessage     = 4000
	maxTitle       = 255
)

// Doer sends one request. *tracker.Client is one.
type Doer interface {
	Do(ctx context.Context, method, url string, h http.Header, body []byte) (*tracker.Response, error)
}

// ErrFork means nothing was posted because the pull request comes from a fork.
var ErrFork = errors.New("pull request from a fork: its token cannot write a check run")

// NewClient returns a client that talks to the API host of e only.
func NewClient(e Env) (*tracker.Client, error) {
	u, err := url.Parse(e.APIURL)
	if err != nil {
		return nil, errors.New("invalid API URL")
	}
	return tracker.NewClient(tracker.Config{
		AllowedHosts:    []string{u.Host},
		AuthScheme:      "Bearer",
		Token:           e.Token,
		RefuseRedirects: true,
	})
}

type annotation struct {
	Path      string `json:"path"`
	StartLine int    `json:"start_line"`
	EndLine   int    `json:"end_line"`
	Level     string `json:"annotation_level"`
	Message   string `json:"message"`
	Title     string `json:"title,omitempty"`
}

type output struct {
	Title       string       `json:"title"`
	Summary     string       `json:"summary"`
	Annotations []annotation `json:"annotations,omitempty"`
}

type checkRun struct {
	Name       string  `json:"name,omitempty"`
	HeadSHA    string  `json:"head_sha,omitempty"`
	Status     string  `json:"status,omitempty"`
	Conclusion string  `json:"conclusion,omitempty"`
	Output     *output `json:"output,omitempty"`
}

func level(s model.Severity) string {
	switch s {
	case model.SeverityBlocker, model.SeverityCritical:
		return "failure"
	case model.SeverityMajor:
		return "warning"
	}
	return "notice"
}

// annotations turns the findings that may be shown into annotations, most
// severe first, and counts those left out.
func annotations(findings []model.Finding) (out []annotation, invalid, over int) {
	findings = slices.Clone(findings)
	decorate.SortBySeverity(findings)
	for _, f := range findings {
		l := f.Location
		switch {
		case l.Path == "": // nothing in the checkout to point at
		case !mdsafe.ValidRepoPath(l.Path):
			invalid++
		case len(out) == maxAnnotations:
			over++
		default:
			start := max(l.StartLine, 1)
			title := mdsafe.Plain(f.EngineID+" "+f.EngineRuleID, maxTitle)
			message := mdsafe.Plain(f.Message, maxMessage)
			if message == "" {
				message = title
			}
			out = append(out, annotation{Path: l.Path, StartLine: start, EndLine: max(l.EndLine, start),
				Level: level(f.Severity), Message: message, Title: title})
		}
	}
	return out, invalid, over
}

// Decorate creates a check run on the head commit, fills it, and completes it.
// The report is rendered before the first request. After the check exists any
// error completes it as failed, never as passed.
func Decorate(ctx context.Context, d Doer, e Env, r *decorate.Report, mode decorate.Mode) error {
	if e.Fork {
		return ErrFork
	}
	visible, _ := r.Split(mode)
	notes, invalid, over := annotations(visible)
	summary, err := decorate.Summary(r, decorate.SummaryOptions{
		Dialect: mdsafe.GFM, Mode: mode, DroppedAnnotations: invalid, OmittedAnnotations: over,
	})
	if err != nil {
		return err
	}
	conclusion, title := "failure", "Quality gate failed"
	if r.Gate.Status == gate.Passed {
		conclusion, title = "success", "Quality gate passed"
	}

	runs := e.APIURL + "/repos/" + e.Repo + "/check-runs"
	resp, err := send(ctx, d, http.MethodPost, runs, http.StatusCreated,
		checkRun{Name: checkName, HeadSHA: e.SHA, Status: "in_progress"})
	if err != nil {
		return fmt.Errorf("create check run: %w", err)
	}
	var created struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(resp.Body, &created); err != nil || created.ID <= 0 {
		return errors.New("create check run: the response has no id")
	}
	run := runs + "/" + strconv.FormatInt(created.ID, 10)

	err = fill(ctx, d, run, title, summary, notes)
	if err == nil {
		_, err = send(ctx, d, http.MethodPatch, run, http.StatusOK, checkRun{Status: "completed", Conclusion: conclusion})
	}
	if err != nil {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		if _, cerr := send(cleanup, d, http.MethodPatch, run, http.StatusOK,
			checkRun{Status: "completed", Conclusion: "failure"}); cerr != nil {
			err = errors.Join(err, fmt.Errorf("mark check run failed: %w", cerr))
		}
		return fmt.Errorf("update check run: %w", err)
	}
	return nil
}

// fill sends the summary with the annotations in batches; GitHub appends them.
func fill(ctx context.Context, d Doer, run, title, summary string, notes []annotation) error {
	for {
		n := min(len(notes), batchSize)
		_, err := send(ctx, d, http.MethodPatch, run, http.StatusOK,
			checkRun{Output: &output{Title: title, Summary: summary, Annotations: notes[:n]}})
		if err != nil {
			return err
		}
		if notes = notes[n:]; len(notes) == 0 {
			return nil
		}
	}
}

// send never puts a response body into an error: it is not ours.
func send(ctx context.Context, d Doer, method, url string, want int, body checkRun) (*tracker.Response, error) {
	data, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	resp, err := d.Do(ctx, method, url, http.Header{
		"Accept":               {"application/vnd.github+json"},
		"Content-Type":         {"application/json"},
		"User-Agent":           {"gatelo"},
		"X-Github-Api-Version": {"2022-11-28"},
	}, data)
	if err != nil {
		return nil, err
	}
	switch resp.Status {
	case want:
		return resp, nil
	case http.StatusForbidden:
		return nil, errors.New(`HTTP 403: give the job the permission "checks: write" in its workflow "permissions:" block`)
	}
	return nil, fmt.Errorf("HTTP %d", resp.Status)
}
