package azuredevops

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// Env is what a pull request build says about itself.
type Env struct {
	CollectionURI string // https, with a trailing slash
	ProjectID     string
	RepositoryID  string
	PullRequest   int
	SourceCommit  string // head of the source branch that this build scanned
	MergeCommit   string // the merge commit the build checks out, if known
	BuildID       int    // zero when unknown
	Token         string
	Fork          bool
}

var (
	idPattern  = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z-]{0,63}$`)
	shaPattern = regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`)
)

// ReadEnv reads the predefined pipeline variables. An error names the variable
// and never contains a value. A build of a fork is skipped, and secrets are
// withheld from it, so for one only Fork is set and nothing else is required.
func ReadEnv(getenv func(string) string) (Env, error) {
	if strings.EqualFold(getenv("SYSTEM_PULLREQUEST_ISFORK"), "true") {
		return Env{Fork: true}, nil
	}
	var errs []error
	read := func(name string, valid func(string) bool) string {
		v := getenv(name)
		switch {
		case v == "":
			errs = append(errs, fmt.Errorf("%s is not set", name))
		case !valid(v):
			errs = append(errs, fmt.Errorf("%s is not valid", name))
		}
		return v
	}
	positive := func(v string) bool {
		n, err := strconv.Atoi(v)
		return err == nil && n > 0
	}
	e := Env{
		CollectionURI: read("SYSTEM_COLLECTIONURI", func(v string) bool {
			u, err := url.Parse(v)
			return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil &&
				u.RawQuery == "" && !u.ForceQuery && u.Fragment == ""
		}),
		ProjectID:    read("SYSTEM_TEAMPROJECTID", idPattern.MatchString),
		RepositoryID: read("BUILD_REPOSITORY_ID", idPattern.MatchString),
		SourceCommit: read("SYSTEM_PULLREQUEST_SOURCECOMMITID", shaPattern.MatchString),
		// An unexpanded macro means the pipeline did not map the variable.
		Token: read("SYSTEM_ACCESSTOKEN", func(v string) bool { return !strings.HasPrefix(v, "$(") }),
	}
	e.PullRequest, _ = strconv.Atoi(read("SYSTEM_PULLREQUEST_PULLREQUESTID", positive))
	e.MergeCommit = getenv("BUILD_SOURCEVERSION")
	if v := getenv("BUILD_BUILDID"); positive(v) {
		e.BuildID, _ = strconv.Atoi(v)
	}
	if err := errors.Join(errs...); err != nil {
		return Env{}, err
	}
	e.CollectionURI = strings.TrimRight(e.CollectionURI, "/") + "/"
	return e, nil
}
