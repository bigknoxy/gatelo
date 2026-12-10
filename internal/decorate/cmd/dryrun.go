package decoratecmd

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"gatelo/internal/tracker"
)

// printer stands in for the network in a dry run: it prints every request that
// would change something and answers reads as for a pull request that has not
// been decorated yet. Headers, which carry the token, are never printed.
type printer struct {
	w      io.Writer
	commit string // head commit of the pretended Azure DevOps iteration
}

func (p *printer) Do(_ context.Context, method, url string, _ http.Header, body []byte) (*tracker.Response, error) {
	reply := func(status int, body string) (*tracker.Response, error) {
		return &tracker.Response{Status: status, Header: http.Header{}, Body: []byte(body)}, nil
	}
	if method == http.MethodGet {
		switch {
		case strings.Contains(url, "/iterations"):
			return reply(http.StatusOK, `{"value":[{"id":1,"sourceRefCommit":{"commitId":"`+p.commit+`"}}]}`)
		case strings.HasSuffix(url, "/connectionData"):
			return reply(http.StatusOK, `{"authenticatedUser":{"id":"dry-run"}}`)
		}
		return reply(http.StatusOK, `{}`)
	}
	var out bytes.Buffer
	if err := json.Indent(&out, body, "", "  "); err != nil {
		return nil, err
	}
	if _, err := fmt.Fprintf(p.w, "%s %s\n%s\n\n", method, url, out.Bytes()); err != nil {
		return nil, err
	}
	// GitHub answers 201 to the request that creates the check run.
	if method == http.MethodPost && strings.HasSuffix(url, "/check-runs") {
		return reply(http.StatusCreated, `{"id":1}`)
	}
	return reply(http.StatusOK, `{"id":1}`)
}
