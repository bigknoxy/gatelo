// Command tracking replays a real git history through the issue-tracking
// matcher using a toy analyser, and reports tracking statistics. Read-only:
// it only runs read-only git commands against the target repo.
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"strconv"
	"strings"

	"gatelo/internal/server/tracking"
)

const engine = "toy"

func git(repo string, args ...string) ([]byte, error) {
	cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, stderr.String())
	}
	return out, nil
}

// readFiles returns path -> content for files in commit matching glob, using
// one ls-tree and one cat-file --batch process.
func readFiles(repo, commit, glob string) (map[string]string, error) {
	out, err := git(repo, "ls-tree", "-r", "-z", commit)
	if err != nil {
		return nil, err
	}
	type ent struct{ sha, p string }
	var ents []ent
	for _, rec := range bytes.Split(out, []byte{0}) {
		if len(rec) == 0 {
			continue
		}
		tab := bytes.IndexByte(rec, '\t')
		if tab < 0 {
			continue
		}
		f := strings.Fields(string(rec[:tab]))
		if len(f) != 3 || f[1] != "blob" {
			continue
		}
		p := string(rec[tab+1:])
		if ok, _ := path.Match(glob, path.Base(p)); ok {
			ents = append(ents, ent{f[2], p})
		}
	}
	files := map[string]string{}
	if len(ents) == 0 {
		return files, nil
	}
	cmd := exec.Command("git", "-C", repo, "cat-file", "--batch")
	stdin, _ := cmd.StdinPipe()
	stdout, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	go func() {
		w := bufio.NewWriter(stdin)
		for _, e := range ents {
			fmt.Fprintln(w, e.sha)
		}
		w.Flush()
		stdin.Close()
	}()
	br := bufio.NewReaderSize(stdout, 1<<20)
	for _, e := range ents {
		hdr, err := br.ReadString('\n')
		if err != nil {
			return nil, err
		}
		f := strings.Fields(hdr)
		if len(f) != 3 {
			return nil, fmt.Errorf("cat-file: bad header %q", hdr)
		}
		size, _ := strconv.Atoi(f[2])
		buf := make([]byte, size+1)
		if _, err := io.ReadFull(br, buf); err != nil {
			return nil, err
		}
		files[e.p] = string(buf[:size])
	}
	if err := cmd.Wait(); err != nil {
		return nil, err
	}
	return files, nil
}

func renames(repo, prev, commit string) (map[string]string, error) {
	out, err := git(repo, "diff", "--name-status", "-M", "-z", prev, commit)
	if err != nil {
		return nil, err
	}
	r := map[string]string{}
	parts := strings.Split(string(out), "\x00")
	for i := 0; i < len(parts); {
		st := parts[i]
		if st == "" {
			i++
			continue
		}
		if st[0] == 'R' || st[0] == 'C' {
			if i+2 < len(parts) && st[0] == 'R' {
				r[parts[i+1]] = parts[i+2]
			}
			i += 3
		} else {
			i += 2
		}
	}
	return r, nil
}

// analyse is the deterministic toy analyser.
func analyse(files map[string]string) []tracking.Finding {
	var out []tracking.Finding
	for p, content := range files {
		lines := strings.Split(content, "\n")
		for i, l := range lines {
			add := func(rule, msg string) {
				out = append(out, tracking.Finding{
					Rule: rule, Engine: engine, Path: p, Line: i + 1, Message: msg,
					LineHash: tracking.LineHash(l), BlockHash: tracking.BlockHash(lines, i),
				})
			}
			if strings.Contains(l, "TODO") || strings.Contains(l, "FIXME") {
				add("toy:todo", "todo marker")
			}
			if len(l) > 120 {
				add("toy:longline", "line too long")
			}
			if strings.Contains(l, "panic(") {
				add("toy:panic", "panic call")
			}
		}
	}
	return out
}

type example struct {
	Commit  string `json:"commit"`
	Rule    string `json:"rule"`
	Path    string `json:"path"`
	OldLine int    `json:"old_line"`
	NewLine int    `json:"new_line"`
}

type summary struct {
	Commits                       int            `json:"commits"`
	FindingsAtHead                int            `json:"findings_at_head"`
	OpenAtHead                    int            `json:"open_issues_at_head"`
	Outcomes                      map[string]int `json:"outcomes"`
	Passes                        map[string]int `json:"passes"`
	Reasons                       map[string]int `json:"reasons"`
	OpenEqualsFindingsEveryCommit bool           `json:"open_equals_findings_every_commit"`
	ChurnCommits                  int            `json:"churn"`
	ChurnExamples                 []example      `json:"churn_examples"`
}

func main() {
	repo := flag.String("repo", "", "path to git repository (read-only)")
	maxN := flag.Int("max", 0, "max number of commits to replay (0 = all)")
	glob := flag.String("glob", "*.go", "file name glob (matched against base name)")
	flag.Parse()
	if *repo == "" {
		fmt.Fprintln(os.Stderr, "usage: tracking -repo <path> [-max N] [-glob '*.go']")
		os.Exit(2)
	}
	if err := run(*repo, *maxN, *glob); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(repo string, maxN int, glob string) error {
	out, err := git(repo, "rev-list", "--first-parent", "--reverse", "HEAD")
	if err != nil {
		return err
	}
	commits := strings.Fields(string(out))
	if maxN > 0 && len(commits) > maxN {
		commits = commits[len(commits)-maxN:] // the newest N, still oldest first
	}
	s := summary{Outcomes: map[string]int{}, Passes: map[string]int{}, Reasons: map[string]int{},
		OpenEqualsFindingsEveryCommit: true, ChurnExamples: []example{}}
	var state []tracking.Issue
	prevFiles := map[string]string{}
	prevCommit := ""
	n := 0
	newKey := func() string { n++; return "K" + strconv.Itoa(n) }

	for _, c := range commits {
		files, err := readFiles(repo, c, glob)
		if err != nil {
			return err
		}
		var rn map[string]string
		if prevCommit != "" {
			if rn, err = renames(repo, prevCommit, c); err != nil {
				return err
			}
		}
		findings := analyse(files)
		analysed := map[string]bool{}
		for p := range files {
			analysed[p] = true
		}
		deleted := map[string]bool{}
		for p := range prevFiles {
			if _, ok := files[p]; !ok {
				if _, renamed := rn[p]; !renamed {
					deleted[p] = true
				}
			}
		}
		rs := tracking.Match(tracking.Input{
			Previous: state, Findings: findings,
			Engines:     map[string]tracking.EngineRun{engine: {OK: true, Files: analysed, Deleted: deleted}},
			ActiveRules: map[string]bool{"toy:todo": true, "toy:longline": true, "toy:panic": true},
			Renames:     rn, NewKey: newKey,
		})

		type rl struct{ rule, lh string }
		closed := map[rl][]tracking.Issue{}
		var opened []tracking.Issue
		state = state[:0:0]
		nonFixed := 0
		for _, r := range rs {
			s.Outcomes[string(r.Outcome)]++
			if r.Pass != "" {
				s.Passes[r.Pass]++
			}
			if r.Reason != "" {
				s.Reasons[r.Reason]++
			}
			switch r.Outcome {
			case tracking.OutcomeClosed:
				closed[rl{r.Issue.Rule, r.Issue.LineHash}] = append(closed[rl{r.Issue.Rule, r.Issue.LineHash}], r.Issue)
			case tracking.OutcomeNew:
				opened = append(opened, r.Issue)
			}
			if r.Issue.Status != tracking.StatusFixed {
				nonFixed++
			}
			state = append(state, r.Issue)
		}
		if nonFixed != len(findings) {
			s.OpenEqualsFindingsEveryCommit = false
		}
		churned := false
		for _, o := range opened {
			if o.LineHash == "" {
				continue
			}
			if cl := closed[rl{o.Rule, o.LineHash}]; len(cl) > 0 {
				churned = true
				if len(s.ChurnExamples) < 20 {
					s.ChurnExamples = append(s.ChurnExamples, example{c[:12], o.Rule, o.Path, cl[0].Line, o.Line})
				}
				closed[rl{o.Rule, o.LineHash}] = cl[1:]
			}
		}
		if churned {
			s.ChurnCommits++
		}
		s.Commits++
		s.FindingsAtHead, s.OpenAtHead = len(findings), nonFixed
		prevFiles, prevCommit = files, c
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(s)
}
