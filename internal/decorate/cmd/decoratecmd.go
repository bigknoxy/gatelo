// Package decoratecmd implements "gatelo decorate".
package decoratecmd

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"gatelo/internal/decorate"
	"gatelo/internal/decorate/azuredevops"
	"gatelo/internal/decorate/github"
	"gatelo/internal/decorate/mdsafe"
	"gatelo/internal/scanner/config"
)

const usage = `Usage: gatelo decorate --sarif <file> --result <file> [options]

Post the output of "gatelo scan --local --out <file> --result <file>" on the
pull request of the current CI run.

Options:
  --platform github|ado|auto     default auto, from GITHUB_ACTIONS or TF_BUILD
  --security-details show|count  default: decoration.security_details in the
                                 config, else show only for a private repository
  --config <file>                default gatelo.yml, if it exists
  --dry-run                      print the requests; send nothing

Exit status: 0 posted or skipped, 2 usage or environment error, 3 the files
could not be read or the platform refused. The gate verdict does not change it.
`

const (
	exitOK    = 0
	exitUsage = 2
	exitPost  = 3

	platformGitHub = "github"
	platformADO    = "ado"
)

type options struct {
	platform, sarif, result, details string
	dryRun                           bool
}

// Run decorates the pull request and returns a process exit code.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	return run(ctx, args, os.Getenv, stdout, stderr, nil)
}

// run takes the environment, and a doer that replaces the network in tests.
func run(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer, doer github.Doer) int {
	// Errors can quote the input files, so each goes out cleaned and on its own
	// line behind a prefix, where CI cannot read it as a command.
	report := func(code int, err error) int {
		for _, line := range strings.Split(err.Error(), "\n") {
			fmt.Fprintln(stderr, "gatelo decorate: "+mdsafe.Plain(line, 500))
		}
		return code
	}
	var o options
	var configPath string
	fs := flag.NewFlagSet("decorate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usage) }
	fs.StringVar(&o.platform, "platform", "auto", "")
	fs.StringVar(&o.sarif, "sarif", "", "")
	fs.StringVar(&o.result, "result", "", "")
	fs.StringVar(&o.details, "security-details", "", "")
	fs.StringVar(&configPath, "config", "", "")
	fs.BoolVar(&o.dryRun, "dry-run", false, "")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	switch {
	case fs.NArg() != 0:
		return report(exitUsage, fmt.Errorf("unexpected arguments: %s", strings.Join(fs.Args(), " ")))
	case o.sarif == "":
		return report(exitUsage, errors.New("--sarif is required"))
	case o.result == "":
		return report(exitUsage, errors.New("--result is required"))
	case o.details != "" && o.details != "show" && o.details != "count":
		return report(exitUsage, errors.New("--security-details must be show or count"))
	}
	var err error
	if o.platform, err = platform(o.platform, getenv); err != nil {
		return report(exitUsage, err)
	}
	if o.details == "" {
		if o.details, err = configured(configPath); err != nil {
			return report(exitUsage, err)
		}
	}

	var post func(*decorate.Report) error
	if o.platform == platformGitHub {
		post, err = githubPost(ctx, o, getenv, stdout, stderr, doer)
	} else {
		post, err = adoPost(ctx, o, getenv, stdout, stderr, doer)
	}
	if err != nil {
		return report(exitUsage, err)
	}
	loaded, err := decorate.Load(o.sarif, o.result)
	if err != nil {
		return report(exitPost, err)
	}
	err = post(loaded)
	switch {
	case errors.Is(err, github.ErrFork), errors.Is(err, azuredevops.ErrFork):
		fmt.Fprintf(stdout, "gatelo decorate: skipped: %v\n", err)
	case err != nil:
		return report(exitPost, err)
	case !o.dryRun:
		fmt.Fprintln(stdout, "gatelo decorate: posted")
	}
	return exitOK
}

func platform(requested string, getenv func(string) string) (string, error) {
	switch requested {
	case platformGitHub, platformADO:
		return requested, nil
	case "auto":
		gh := strings.EqualFold(getenv("GITHUB_ACTIONS"), "true")
		ado := strings.EqualFold(getenv("TF_BUILD"), "true")
		if gh != ado {
			if gh {
				return platformGitHub, nil
			}
			return platformADO, nil
		}
		return "", errors.New("cannot tell the platform from GITHUB_ACTIONS and TF_BUILD: pass --platform")
	}
	return "", errors.New("--platform must be github, ado or auto")
}

// configured returns decoration.security_details, or "" when there is none.
func configured(path string) (string, error) {
	requested := path != ""
	if !requested {
		path = "gatelo.yml"
	}
	cfg, err := config.Load(path)
	if !requested && errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return cfg.Decoration.SecurityDetails, nil
}

// mode shows security details only when asked to, or when the repository is
// known to be private.
func mode(details string, private func() bool) decorate.Mode {
	switch {
	case details != "":
		return decorate.Mode(details)
	case private():
		return decorate.ShowDetails
	}
	return decorate.CountOnly
}

const placeholderSHA = "0000000000000000000000000000000000000000"

func githubPost(ctx context.Context, o options, getenv func(string) string, stdout, stderr io.Writer, doer github.Doer) (func(*decorate.Report) error, error) {
	env, err := github.ReadEnv(getenv)
	if err != nil {
		if !o.dryRun {
			return nil, err
		}
		fmt.Fprintln(stderr, "gatelo decorate: incomplete CI environment, dry run uses placeholder values")
		env = github.Env{APIURL: "https://api.github.com", Repo: "OWNER/REPO", SHA: placeholderSHA}
	}
	switch {
	case o.dryRun:
		doer = &printer{w: stdout}
	case doer == nil && !env.Fork:
		if doer, err = github.NewClient(env); err != nil {
			return nil, err
		}
	}
	return func(r *decorate.Report) error {
		return github.Decorate(ctx, doer, env, r, mode(o.details, func() bool { return env.Private }))
	}, nil
}

func adoPost(ctx context.Context, o options, getenv func(string) string, stdout, stderr io.Writer, doer github.Doer) (func(*decorate.Report) error, error) {
	env, err := azuredevops.ReadEnv(getenv)
	if err != nil {
		if !o.dryRun {
			return nil, err
		}
		fmt.Fprintln(stderr, "gatelo decorate: incomplete CI environment, dry run uses placeholder values")
		env = azuredevops.Env{CollectionURI: "https://dev.azure.example/ORG/", ProjectID: "PROJECT",
			RepositoryID: "REPOSITORY", PullRequest: 1, SourceCommit: placeholderSHA}
	}
	switch {
	case o.dryRun:
		doer = &printer{w: stdout, commit: env.SourceCommit}
	case doer == nil && !env.Fork:
		if doer, err = azuredevops.NewClient(env); err != nil {
			return nil, err
		}
	}
	return func(r *decorate.Report) error {
		m := mode(o.details, func() bool { return !env.Fork && azuredevops.Private(ctx, doer, env) })
		return azuredevops.Decorate(ctx, doer, env, r, m)
	}, nil
}
