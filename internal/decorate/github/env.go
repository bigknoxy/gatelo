package github

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"regexp"
	"strings"
)

const defaultAPIURL = "https://api.github.com"

// maxEventBytes is more than GitHub's own 25 MB cap on a webhook payload.
const maxEventBytes = 32 << 20

// Env is what the CI job says about the run. Nothing in it comes from the files
// being decorated.
type Env struct {
	APIURL string
	Repo   string // "owner/name"
	SHA    string // head commit the check is attached to
	Token  string
	// Fork is a pull request whose head is in another repository; its token
	// cannot write a check.
	Fork bool
	// Private is true only when the event says the repository is private.
	Private bool
}

var (
	repoRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
	shaRe  = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)
)

type payload struct {
	PullRequest *struct {
		Head struct {
			SHA  string `json:"sha"`
			Repo *struct {
				FullName string `json:"full_name"`
			} `json:"repo"`
		} `json:"head"`
	} `json:"pull_request"`
	Repository *struct {
		Private bool `json:"private"`
	} `json:"repository"`
}

// ReadEnv reads the GitHub Actions environment. An error names the variable at
// fault and never includes its value. A fork is skipped, so what is needed only
// for posting, such as the token, is not required of one.
func ReadEnv(getenv func(string) string) (Env, error) {
	e := Env{APIURL: defaultAPIURL, Repo: getenv("GITHUB_REPOSITORY"), SHA: getenv("GITHUB_SHA"), Token: getenv("GITHUB_TOKEN")}
	_, name, _ := strings.Cut(e.Repo, "/")
	if !repoRe.MatchString(e.Repo) || strings.HasPrefix(e.Repo, ".") || name == "." || name == ".." {
		return Env{}, errors.New("GITHUB_REPOSITORY is not set to owner/name")
	}
	pullRequest := strings.HasPrefix(getenv("GITHUB_EVENT_NAME"), "pull_request")
	var p payload
	if path := getenv("GITHUB_EVENT_PATH"); path != "" {
		var err error
		if p, err = readEvent(path); err != nil {
			// Without the payload a pull request would be decorated on the
			// merge commit, where nobody sees it.
			if pullRequest {
				return Env{}, fmt.Errorf("GITHUB_EVENT_PATH: %w", err)
			}
			p = payload{}
		}
	}
	if pullRequest {
		if p.PullRequest == nil || !shaRe.MatchString(p.PullRequest.Head.SHA) {
			return Env{}, errors.New("GITHUB_EVENT_PATH has no pull request head commit")
		}
		e.SHA = p.PullRequest.Head.SHA
		repo := p.PullRequest.Head.Repo
		e.Fork = repo == nil || !strings.EqualFold(repo.FullName, e.Repo)
	}
	e.Private = p.Repository != nil && p.Repository.Private
	if e.Fork {
		return e, nil
	}
	if e.Token == "" {
		return Env{}, errors.New("GITHUB_TOKEN is not set")
	}
	if v := getenv("GITHUB_API_URL"); v != "" {
		u, err := url.Parse(v)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return Env{}, errors.New("GITHUB_API_URL must be a plain https URL")
		}
		e.APIURL = strings.TrimRight(v, "/")
	}
	if !shaRe.MatchString(e.SHA) {
		return Env{}, errors.New("GITHUB_SHA is not set to a commit id")
	}
	return e, nil
}

func readEvent(path string) (payload, error) {
	var p payload
	f, err := os.Open(path)
	if err != nil {
		return p, errors.New("cannot be opened")
	}
	defer f.Close()
	if err := json.NewDecoder(io.LimitReader(f, maxEventBytes)).Decode(&p); err != nil {
		return payload{}, errors.New("is not a JSON event payload")
	}
	return p, nil
}
