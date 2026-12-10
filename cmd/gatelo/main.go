// Command gatelo is the Gatelo scanner CLI.
package main

import (
	"context"
	"fmt"
	"io"
	"os"

	decoratecmd "gatelo/internal/decorate/cmd"
	"gatelo/internal/scanner/execcmd"
	"gatelo/internal/scanner/fixcmd"
	"gatelo/internal/scanner/reportcmd"
	"gatelo/internal/scanner/scancmd"
	"gatelo/internal/version"
)

const usage = `Usage: gatelo <command>

Commands:
  scan       import reports or run pinned engines, then evaluate the advisory gate
  report     file SARIF findings as GitHub issues or Azure DevOps work items (dry run by default)
  exec       run your build with Roslyn analyzers on and record verified evidence for scan
  fix        apply deterministic fixes (ruff, npm audit) in a clean worktree, verify, and write a patch
  decorate   post the gate result of a scan on the pull request (GitHub or Azure DevOps)
  version    print version, commit and build date
`

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "scan":
		return scancmd.Run(args[1:], stdout, stderr)
	case "exec":
		return execcmd.Run(context.Background(), args[1:], stdout, stderr)
	case "report":
		return reportcmd.Run(args[1:], stdout, stderr)
	case "fix":
		return fixcmd.Run(args[1:], stdout, stderr)
	case "decorate":
		return decoratecmd.Run(context.Background(), args[1:], stdout, stderr)
	case "version":
		v := version.Get()
		fmt.Fprintf(stdout, "gatelo version %s\ncommit: %s\nbuilt: %s\n", v.Version, v.Commit, v.Date)
		return 0
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return 0
	default:
		fmt.Fprintf(stderr, "gatelo: unknown command %q\n\n%s", args[0], usage)
		return 2
	}
}
