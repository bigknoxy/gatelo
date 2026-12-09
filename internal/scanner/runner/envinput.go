package runner

import "context"

// EnvInput provides the private run directory and installed runtimes to an
// environment provider.
type EnvInput struct {
	Dir      string            // the private temp dir (0700, outside root)
	Runtimes map[string]string // runtime name -> install dir, from provisioning (hook d)
}

// EnvProvider returns KEY=VALUE entries added after allowedEnv. Adapter
// values replace same-named keys. Run calls Env after Prepare; an error, or an
// entry that mergeEnv rejects, fails the run without starting the engine.
type EnvProvider interface {
	Env(in EnvInput) ([]string, error)
}

// Preflight runs after the environment is built and before the engine starts.
type Preflight interface {
	Preflight(ctx context.Context, root string, in EnvInput) error
}
