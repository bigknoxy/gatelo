package fixcmd

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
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
// from the environment. The header is scoped to the push host and redirects
// are refused, so it is never sent anywhere else. System and global config
// are ignored by the caller, so no other extraheader is added.
func (s *prSettings) gitAuthEnv(remoteURL string) []string {
	scope := "http.extraheader"
	if u, err := url.Parse(remoteURL); err == nil && u.Host != "" {
		scope = "http." + u.Scheme + "://" + u.Host + "/.extraheader"
	}
	// Command-line config outranks every config file, so these hold even if
	// the bare repository's own config were tampered with.
	return []string{
		"GIT_CONFIG_COUNT=4",
		"GIT_CONFIG_KEY_0=http.followRedirects", "GIT_CONFIG_VALUE_0=false",
		"GIT_CONFIG_KEY_1=http.sslVerify", "GIT_CONFIG_VALUE_1=true",
		"GIT_CONFIG_KEY_2=credential.helper", "GIT_CONFIG_VALUE_2=",
		"GIT_CONFIG_KEY_3=" + scope, "GIT_CONFIG_VALUE_3=Authorization: " + s.authValue(),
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
	rec.LLM, rec.LLMHost = cr.LLM, strings.TrimPrefix(r.cfg.Fix.LLM.Endpoint, "https://")
	if wt.Base == "" || wt.Tree == "" {
		return fail("no verified tree recorded")
	}
	rec.BaseSHA = wt.Base
	title, body, err := renderPR(rec)
	if err != nil {
		return fail("%v", err)
	}

	// An open PR from our branch: refresh its body, push nothing. It is ours
	// only if it carries the marker, was made by the token's own identity and
	// has its head in this repository. Anything else on this branch name is
	// left alone and fails the run for a human to look at.
	ex, err := s.api.FindOpen(ctx, branch)
	if err != nil {
		return fail("looking for an open PR: %v", err)
	}
	if ex != nil {
		refuse := func(why string) PRResult {
			return PRResult{Status: PRFailed, ID: ex.ID, URL: ex.URL, Branch: branch,
				Reason: fmt.Sprintf("open PR %s on branch %s is not ours (%s); not updated and nothing pushed, a person must review it", ex.ID, branch, why)}
		}
		if !strings.Contains(ex.Body, prMarker(name, hash)) {
			return refuse("no gatelo marker in its body")
		}
		if ex.Fork {
			return refuse("its head is not a branch of this repository")
		}
		me, err := s.api.Whoami(ctx)
		if err != nil {
			return fail("open PR %s exists on branch %s; could not read the token's identity to check its author: %v", ex.ID, branch, err)
		}
		if !ex.Author.same(me) {
			return refuse("its author is not the identity of the token in use")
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
	// Every call that carries the credential runs in a fresh bare repository
	// with system and global git config ignored. The checked-out repository's
	// config (shared with the worktree, and writable by the test command) is
	// never read while the credential is present, so an injected
	// url.<x>.insteadOf, credential helper or proxy cannot redirect it.
	pushDir, err := os.MkdirTemp("", "gatelo-push-")
	if err != nil {
		return fail("push directory: %v", err)
	}
	defer os.RemoveAll(pushDir)
	bare := filepath.Join(pushDir, "repo.git")
	clean := []string{"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull, "HOME=" + pushDir, "XDG_CONFIG_HOME=" + pushDir}
	plain := git{x: r.d.Exec, env: ScrubEnv(r.d.Environ(), clean...)}
	if _, err := plain.run(ctx, pushDir, "init", "--bare", "--quiet", bare); err != nil {
		return fail("push repository: %v", err)
	}
	// A process the test command left behind could rewrite the bare
	// repository's config (insteadOf, proxy) before the credential is used.
	// Its bytes are recorded now and checked before each credentialed call.
	cfgPath := filepath.Join(bare, "config")
	cfgWant, err := os.ReadFile(cfgPath)
	if err != nil {
		return fail("push repository: %v", err)
	}
	cfgSame := func() bool {
		got, err := os.ReadFile(cfgPath)
		return err == nil && bytes.Equal(got, cfgWant) && !exists(filepath.Join(bare, "info", "grafts"))
	}
	netg := plain
	if !local {
		netg.env = ScrubEnv(r.d.Environ(), append(clean, s.gitAuthEnv(remoteURL)...)...)
	}
	if !cfgSame() {
		return fail("the push repository's config changed; refusing to use the credential")
	}
	out, err := netg.run(ctx, bare, "ls-remote", "--heads", remoteURL, "refs/heads/"+branch)
	if err != nil {
		return fail("checking the remote branch: %v", err)
	}
	if strings.TrimSpace(out) != "" {
		return PRResult{Status: PRSkipped, Branch: branch, Reason: "branch exists"}
	}

	// The commit is built from the tree recorded when the path guard ran, on
	// the commit the fix was verified against. Nothing written later (by the
	// re-scan or the test command), and no HEAD move, reaches the PR.
	msg := fmt.Sprintf("gatelo: fix %d %s finding(s)", len(t.Keys), name)
	cg := wt.g
	cg.env = append(append([]string{}, cg.env...),
		"GIT_AUTHOR_NAME="+s.gitName, "GIT_AUTHOR_EMAIL="+s.gitEmail,
		"GIT_COMMITTER_NAME="+s.gitName, "GIT_COMMITTER_EMAIL="+s.gitEmail)
	commit, err := cg.run(ctx, wt.Top, "-c", "commit.gpgsign=false", "commit-tree", wt.Tree, "-p", wt.Base,
		"-m", msg, "-m", "Opened by gatelo fix. Finding set "+hash+".")
	if err != nil {
		return fail("committing: %v", err)
	}
	commit = strings.TrimSpace(commit)
	// Hand the objects to the bare repository with no credential involved.
	if _, err := wt.g.run(ctx, wt.Top, "push", "--quiet", "--no-verify", bare, commit+":refs/heads/"+branch); err != nil {
		return fail("staging the commit: %v", err)
	}
	got, err := plain.run(ctx, bare, "rev-parse", "--verify", "refs/heads/"+branch)
	if err != nil || strings.TrimSpace(got) != commit {
		return fail("the staged commit does not match the verified fix")
	}
	parent, err := plain.run(ctx, bare, "rev-parse", "--verify", commit+"^")
	if err != nil || strings.TrimSpace(parent) != wt.Base {
		return fail("the fix commit is not based on the verified commit")
	}
	if !cfgSame() {
		return fail("the push repository's config changed; refusing to use the credential")
	}
	if _, err := netg.run(ctx, bare, "push", "--no-verify", remoteURL, commit+":refs/heads/"+branch); err != nil {
		return fail("push: %v", err)
	}
	pr, err := s.api.Create(ctx, branch, base, title, body)
	if err != nil {
		return fail("branch %s was pushed but opening the PR failed: %v", branch, err)
	}
	return PRResult{Status: PRCreated, ID: pr.ID, URL: pr.URL, Branch: branch}
}

func exists(p string) bool { _, err := os.Lstat(p); return err == nil }

// gitPlain is git with the scrubbed environment and no credential.
func (r *runner) gitPlain() git { return git{x: r.d.Exec, env: ScrubEnv(r.d.Environ())} }
