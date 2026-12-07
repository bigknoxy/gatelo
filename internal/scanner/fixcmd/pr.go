package fixcmd

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"gatelo/internal/scanner/config"
	"gatelo/internal/scanner/reportcmd"
	"gatelo/internal/tracker"
	"gatelo/internal/version"
)

// PR statuses.
const (
	PRCreated = "created"
	PRUpdated = "updated"
	PRSkipped = "skipped"
	PRFailed  = "failed"
)

// PRResult is the pull request outcome for one accepted class.
type PRResult struct {
	Status string `json:"status"` // created, updated, skipped, failed
	URL    string `json:"url,omitempty"`
	ID     string `json:"id,omitempty"`
	Branch string `json:"branch,omitempty"`
	Reason string `json:"reason,omitempty"`
}

const (
	defaultGitName  = "gatelo-bot"
	defaultGitEmail = "gatelo-bot@users.noreply.github.com"
)

// prSettings is the resolved --open-pr configuration of a run.
type prSettings struct {
	api        prAPI
	platform   string // config.KindGitHub or KindADO
	base       string // --base-branch, or looked up once
	remote     string
	token      string
	pushHost   string // the only https host a push may go to
	gitName    string
	gitEmail   string
	allowLocal bool
	insecure   bool // test-only: http remotes
	runOpts    tracker.RenderOptions
	engines    map[string]string
}

// detectPlatform picks the platform: the flag, then tracker.kind, then CI.
func detectPlatform(flagVal, cfgKind string, getenv func(string) string) (string, error) {
	switch flagVal {
	case "":
	case config.KindGitHub, config.KindADO:
		return flagVal, nil
	default:
		return "", fmt.Errorf("--platform must be github or ado, got %q", flagVal)
	}
	if cfgKind != "" {
		return cfgKind, nil
	}
	switch {
	case getenv("GITHUB_ACTIONS") == "true":
		return config.KindGitHub, nil
	case getenv("TF_BUILD") != "":
		return config.KindADO, nil
	}
	return "", errors.New("--open-pr needs --platform github|ado (or tracker.kind)")
}

// newPRSettings reads credentials and coordinates from the environment. A
// missing variable is reported by name only.
func newPRSettings(kind, base, remote string, d Deps, engines map[string]string) (*prSettings, error) {
	g := d.Getenv
	need := func(name string) (string, error) {
		if v := g(name); v != "" {
			return v, nil
		}
		return "", fmt.Errorf("environment variable %s is required for --open-pr", name)
	}
	s := &prSettings{platform: kind, base: base, remote: remote, allowLocal: d.AllowLocalRemote, insecure: d.AllowInsecureHTTP,
		gitName: g("GATELO_GIT_NAME"), gitEmail: g("GATELO_GIT_EMAIL"),
		runOpts: reportcmd.RenderOptionsFor(kind, g), engines: engines}
	if s.gitName == "" {
		s.gitName = defaultGitName
	}
	if s.gitEmail == "" {
		s.gitEmail = defaultGitEmail
	}
	for _, v := range []string{s.gitName, s.gitEmail} {
		if strings.ContainsAny(v, "\r\n\x00<>") {
			return nil, errors.New("GATELO_GIT_NAME and GATELO_GIT_EMAIL must be single-line plain text")
		}
	}
	p := PRParams{Kind: kind, AllowInsecureHTTP: d.AllowInsecureHTTP}
	var err error
	if kind == config.KindGitHub {
		if p.Token, err = need("GITHUB_TOKEN"); err != nil {
			return nil, err
		}
		repo, err := need("GITHUB_REPOSITORY")
		if err != nil {
			return nil, err
		}
		o, r, ok := strings.Cut(repo, "/")
		if !ok || o == "" || r == "" || strings.Contains(r, "/") {
			return nil, errors.New("environment variable GITHUB_REPOSITORY must be owner/repo")
		}
		p.Owner, p.Repo, p.APIURL = o, r, g("GITHUB_API_URL")
		srv := g("GITHUB_SERVER_URL")
		if srv == "" {
			srv = "https://github.com"
		}
		if u, err := url.Parse(srv); err == nil {
			s.pushHost = strings.ToLower(u.Host)
		}
	} else {
		if p.Token, err = need("SYSTEM_ACCESSTOKEN"); err != nil {
			return nil, err
		}
		if p.OrgURL, err = need("SYSTEM_COLLECTIONURI"); err != nil {
			return nil, err
		}
		if p.Project, err = need("SYSTEM_TEAMPROJECT"); err != nil {
			return nil, err
		}
		p.RepoName = g("BUILD_REPOSITORY_NAME")
		p.RepoRef = g("BUILD_REPOSITORY_ID")
		if p.RepoRef == "" {
			p.RepoRef = p.RepoName
		}
		if p.RepoRef == "" {
			return nil, errors.New("environment variable BUILD_REPOSITORY_NAME or BUILD_REPOSITORY_ID is required for --open-pr")
		}
		if u, err := url.Parse(p.OrgURL); err == nil {
			s.pushHost = strings.ToLower(u.Host)
		}
	}
	s.token = p.Token
	f := d.PR
	if f == nil {
		f = DefaultPRFactory
	}
	if s.api, err = f(p); err != nil {
		return nil, err
	}
	return s, nil
}

// redact removes the token, and the encoded header value derived from it,
// from text that may be printed.
func (s *prSettings) redact(text string) string {
	if s.token == "" {
		return text
	}
	for _, x := range []string{s.authValue(), base64.StdEncoding.EncodeToString([]byte("x-access-token:" + s.token)), s.token} {
		if x != "" {
			text = strings.ReplaceAll(text, x, "[REDACTED]")
		}
	}
	return text
}

// authValue is the Authorization header value for git over https.
func (s *prSettings) authValue() string {
	if s.platform == config.KindGitHub {
		return "Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:"+s.token))
	}
	return "Bearer " + s.token
}

// gitAuthEnv returns the environment entries that give git the credential.
// The credential never appears in argv: git reads GIT_CONFIG_COUNT/KEY/VALUE
// from the environment. The first entry clears any extraheader already set
// (for example by an earlier checkout step) so only one Authorization header
// is sent.
func (s *prSettings) gitAuthEnv() []string {
	return []string{
		"GIT_CONFIG_COUNT=2",
		"GIT_CONFIG_KEY_0=http.extraheader", "GIT_CONFIG_VALUE_0=",
		"GIT_CONFIG_KEY_1=http.extraheader", "GIT_CONFIG_VALUE_1=Authorization: " + s.authValue(),
	}
}

// checkRemote validates the push target and reports whether it is a local
// remote (tests) that gets no credential.
func (s *prSettings) checkRemote(raw string) (clean string, local bool, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", false, errors.New("remote has no URL")
	}
	u, perr := url.Parse(raw)
	switch {
	case perr == nil && (u.Scheme == "https" || (s.insecure && u.Scheme == "http")):
		if u.User != nil {
			if _, hasPw := u.User.Password(); hasPw {
				return "", false, errors.New("remote URL carries a password; refusing")
			}
			u.User = nil
		}
		if s.pushHost == "" || strings.ToLower(u.Host) != s.pushHost {
			return "", false, fmt.Errorf("remote host %q is not the platform host; refusing to send the credential", u.Host)
		}
		return u.String(), false, nil
	case s.allowLocal && (perr != nil || u.Scheme == "" || u.Scheme == "file"):
		return raw, true, nil
	}
	return "", false, errors.New("remote must be an https URL on the platform host")
}

// publish commits the verified patch on a branch in the fix worktree, pushes
// it and opens (or refreshes) one draft PR. It never force-pushes, never
// touches an existing branch, and never calls a merge, approve or vote
// endpoint. The result is recorded on cr.PR; an error becomes status failed.
func (r *runner) publish(ctx context.Context, wt *worktree, c Class, t Target, cr *ClassResult) {
	res := r.publish1(ctx, wt, c, t, cr)
	res.Reason = r.pr.redact(res.Reason)
	cr.PR = &res
}

func (r *runner) publish1(ctx context.Context, wt *worktree, c Class, t Target, cr *ClassResult) PRResult {
	s := r.pr
	fail := func(format string, a ...any) PRResult {
		return PRResult{Status: PRFailed, Reason: fmt.Sprintf(format, a...)}
	}
	name := c.Name()
	if secretClass(name) || !classNameRe.MatchString(name) {
		return fail("class %q cannot be opened as a PR", name)
	}
	hash := keyHash(t.Keys)
	branch := branchName(name, hash)
	base := s.base
	if base == "" {
		b, err := s.api.DefaultBranch(ctx)
		if err != nil {
			return fail("default branch: %v", err)
		}
		base, s.base = b, b
	}
	rec := prRecord{Class: name, Hash: hash, Keys: t.Keys, Base: base, Branch: branch, Tests: cr.Tests,
		TestCmd: r.cfg.Fix.TestCommand, Version: version.Get().Version, RunURL: s.runOpts.RunURL, RunID: s.runOpts.RunID,
		Platform: s.platform, Engines: s.engines}
	if cr.Stats != nil {
		rec.Stats = *cr.Stats
	}
	sha, err := wt.g.run(ctx, wt.Top, "rev-parse", "HEAD")
	if err != nil {
		return fail("%v", err)
	}
	rec.BaseSHA = strings.TrimSpace(sha)
	title, body, err := renderPR(rec)
	if err != nil {
		return fail("%v", err)
	}

	// An open PR from our branch: refresh its body, push nothing.
	ex, err := s.api.FindOpen(ctx, branch)
	if err != nil {
		return fail("looking for an open PR: %v", err)
	}
	if ex != nil {
		if !strings.Contains(ex.Body, prMarker(name, hash)) {
			return PRResult{Status: PRSkipped, ID: ex.ID, URL: ex.URL, Branch: branch, Reason: "an open PR from this branch exists but was not opened by gatelo"}
		}
		if err := s.api.Update(ctx, ex.ID, title, body); err != nil {
			return fail("updating PR %s: %v", ex.ID, err)
		}
		return PRResult{Status: PRUpdated, ID: ex.ID, URL: ex.URL, Branch: branch}
	}

	// Push credentials live only in the environment of the git calls that talk to the remote.
	remote := s.remote
	if remote == "" {
		remote = "origin"
	}
	raw, err := r.gitPlain().run(ctx, r.root, "remote", "get-url", remote)
	if err != nil {
		return fail("remote %q: %v", remote, err)
	}
	remoteURL, local, err := s.checkRemote(raw)
	if err != nil {
		return fail("%v", err)
	}
	netg := git{x: r.d.Exec, env: ScrubEnv(r.d.Environ())}
	if !local {
		netg.env = ScrubEnv(r.d.Environ(), s.gitAuthEnv()...)
	}
	out, err := netg.run(ctx, wt.Top, "ls-remote", "--heads", remoteURL, "refs/heads/"+branch)
	if err != nil {
		return fail("checking the remote branch: %v", err)
	}
	if strings.TrimSpace(out) != "" {
		return PRResult{Status: PRSkipped, Branch: branch, Reason: "branch exists"}
	}

	// Commit on the detached HEAD: no local branch, so the source repo's refs
	// (shared with the worktree) are left untouched.
	msg := fmt.Sprintf("gatelo: fix %d %s finding(s)", len(t.Keys), name)
	if _, err := wt.g.run(ctx, wt.Top, "-c", "user.name="+s.gitName, "-c", "user.email="+s.gitEmail,
		"-c", "commit.gpgsign=false", "commit", "-q", "--no-verify", "-m", msg, "-m", "Opened by gatelo fix. Finding set "+hash+"."); err != nil {
		return fail("committing: %v", err)
	}
	parent, err := wt.g.run(ctx, wt.Top, "rev-parse", "HEAD^")
	if err != nil || strings.TrimSpace(parent) != rec.BaseSHA {
		return fail("the fix commit is not based on the verified commit")
	}
	if _, err := netg.run(ctx, wt.Top, "push", "--no-verify", remoteURL, "HEAD:refs/heads/"+branch); err != nil {
		return fail("push: %v", err)
	}
	pr, err := s.api.Create(ctx, branch, base, title, body)
	if err != nil {
		return fail("branch %s was pushed but opening the PR failed: %v", branch, err)
	}
	return PRResult{Status: PRCreated, ID: pr.ID, URL: pr.URL, Branch: branch}
}

// gitPlain is git with the scrubbed environment and no credential.
func (r *runner) gitPlain() git { return git{x: r.d.Exec, env: ScrubEnv(r.d.Environ())} }
