package golang

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"gatelo/internal/scanner/runner"
	"gatelo/internal/scanner/runner/goenv"
)

// stateName is the file Prepare writes into the run's private directory.
const stateName = "golang-state.json"

// state is what Prepare learns that Env and Coverage need later. Env runs
// after Prepare, has the runtime directory but not the tree root.
type state struct {
	Inventory   Inventory `json:"inventory"`
	ModMode     string    `json:"mod_mode"`
	ModCache    string    `json:"mod_cache"`
	GoDirective string    `json:"go_directive"`
}

// envDirs are directories under the run dir that engines expect to exist:
// HOME, and the per-OS cache locations goenv points at.
var envDirs = []string{"home", "xdgcache", "localappdata", "appdata"}

// Prepare checks the module layout, inventories the tree, resolves the module
// mode and cache, and records them in dir. An invalid GATELO_GOMODCACHE fails
// here, before the engine starts.
//
// exclude is sources.exclude; see CheckLayout.
func Prepare(root, dir string, exclude []string) error {
	directive, skip, err := CheckLayout(root, exclude)
	if err != nil {
		return err
	}
	inv, err := Scan(root, skip)
	if err != nil {
		return fmt.Errorf("listing Go files: %w", err)
	}
	mode, err := goenv.ModMode(root)
	if err != nil {
		return err
	}
	cache, err := goenv.ModCache(root)
	if err != nil {
		return err
	}
	for _, d := range envDirs {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o700); err != nil {
			return fmt.Errorf("creating the Go environment directory: %w", err)
		}
	}
	data, err := json.Marshal(state{Inventory: inv, ModMode: mode, ModCache: cache, GoDirective: directive})
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, stateName), data, 0o600); err != nil {
		return fmt.Errorf("writing the Go state: %w", err)
	}
	return nil
}

func readState(dir string) (state, error) {
	var st state
	data, err := os.ReadFile(filepath.Join(dir, stateName))
	if err == nil {
		err = json.Unmarshal(data, &st)
	}
	if err != nil {
		return state{}, fmt.Errorf("reading the Go state: %w", err)
	}
	if st.ModMode == "" {
		return state{}, fmt.Errorf("reading the Go state: no module mode")
	}
	return st, nil
}

// Env builds the hermetic Go environment. It fails when the module's go
// directive is newer than the pinned toolchain, before the engine starts.
func Env(in runner.EnvInput) ([]string, error) {
	st, err := readState(in.Dir)
	if err != nil {
		return nil, err
	}
	env, err := goenv.Env(in, st.ModMode, st.ModCache)
	if err != nil {
		return nil, err
	}
	// The archive extracts under go/; goenv.Env validated the runtime entry.
	if err := CheckToolchain(st.GoDirective, filepath.Join(in.Runtimes["go"], "go")); err != nil {
		return nil, err
	}
	return env, nil
}

// Coverage reports the inventory Prepare recorded.
func Coverage(v runner.Validation) (runner.Coverage, error) {
	st, err := readState(v.Dir)
	if err != nil {
		return runner.Coverage{}, err
	}
	return runner.Coverage{Known: true, Analysed: st.Inventory.Analysed, Skipped: st.Inventory.Skipped}, nil
}
