package runner

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

var envKey = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// mergeEnv returns base with the entries of extra, which come from an
// EnvProvider, applied to it: an extra key replaces the base entry of the same
// name in place, and a new key is appended. Keys compare without case when
// goos is "windows", as in allowedEnv. base and extra are not modified, and the
// result is never nil.
//
// Only extra is checked. It fails on an entry without "=", an invalid or
// repeated key, a key that denied rejects, and a PATH with an element that is
// not inside one of pathDirs (see checkPath). With no pathDirs every extra PATH
// fails. Errors never repeat a value, apart from a rejected PATH element.
func mergeEnv(base, extra []string, goos string, pathDirs ...string) ([]string, error) {
	fold := func(key string) string {
		if goos == "windows" {
			return strings.ToUpper(key)
		}
		return key
	}
	added := make(map[string]string, len(extra)) // folded key -> entry
	var order []string                           // folded keys, as in extra
	for i, kv := range extra {
		key, value, ok := strings.Cut(kv, "=")
		if !ok {
			return nil, fmt.Errorf("environment entry %d has no \"=\"", i+1)
		}
		if !envKey.MatchString(key) {
			return nil, fmt.Errorf("environment entry %d has an invalid key", i+1)
		}
		if denied(key) {
			return nil, fmt.Errorf("environment key %s is not allowed", key)
		}
		k := fold(key)
		if _, ok := added[k]; ok {
			return nil, fmt.Errorf("environment key %s is set twice", key)
		}
		if k == fold("PATH") {
			if err := checkPath(value, pathDirs); err != nil {
				return nil, err
			}
		}
		added[k] = kv
		order = append(order, k)
	}
	out := []string{}
	replaced := make(map[string]bool, len(added))
	seen := make(map[string]bool, len(base))
	for _, kv := range base {
		key, _, _ := strings.Cut(kv, "=")
		k := fold(key)
		if seen[k] { // only the first base entry of a key survives
			continue
		}
		seen[k] = true
		if e, ok := added[k]; ok {
			out = append(out, e)
			replaced[k] = true
		} else {
			out = append(out, kv)
		}
	}
	for _, k := range order {
		if !replaced[k] {
			out = append(out, added[k])
		}
	}
	return out, nil
}

// denied reports whether an EnvProvider may not set key: the variables that
// make a loader, interpreter or shell run other code, the variables that
// weaken or replace TLS trust, and proxy settings. Case
// is ignored on every system.
func denied(key string) bool {
	upper := strings.ToUpper(key)
	if strings.HasPrefix(upper, "LD_") || strings.HasPrefix(upper, "DYLD_") {
		return true
	}
	if slices.Contains([]string{"NODE_OPTIONS", "NODE_PATH", "PYTHONPATH", "PYTHONSTARTUP", "PYTHONHOME", "BASH_ENV", "ENV",
		"NODE_TLS_REJECT_UNAUTHORIZED", "NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE", "SSL_CERT_DIR"}, upper) {
		return true
	}
	return strings.HasSuffix(strings.ToLower(key), "_proxy")
}

// checkPath requires every element of the PATH value to be an absolute path,
// without ".." components, that is one of dirs or lies below one. The check is
// first on the names. Splitting and path syntax are
// those of the host. Each element must also exist, and after links are
// resolved (in the element and in dirs) it must still lie inside one of dirs.
func checkPath(value string, dirs []string) error {
	elements := filepath.SplitList(value)
	if len(elements) == 0 {
		return errors.New("PATH is empty")
	}
	for _, e := range elements {
		if !filepath.IsAbs(e) {
			return fmt.Errorf("PATH element %q is not absolute", e)
		}
		// ".." is refused rather than cleaned away: the system resolves it
		// after following links, so cleaning could name another directory.
		if slices.Contains(strings.Split(filepath.ToSlash(e), "/"), "..") {
			return fmt.Errorf("PATH element %q contains \"..\"", e)
		}
		if !slices.ContainsFunc(dirs, func(dir string) bool { return contains(dir, e) }) {
			return fmt.Errorf("PATH element %q is outside the runtime and engine directories", e)
		}
		// Links are resolved too, so a link inside an allowed directory
		// cannot lead outside it. An element that cannot be resolved fails.
		real, err := filepath.EvalSymlinks(e)
		if err != nil {
			return fmt.Errorf("PATH element %q cannot be resolved", e)
		}
		if !slices.ContainsFunc(dirs, func(dir string) bool {
			rd, err := filepath.EvalSymlinks(dir)
			return err == nil && contains(rd, real)
		}) {
			return fmt.Errorf("PATH element %q resolves outside the runtime and engine directories", e)
		}
	}
	return nil
}

// contains reports whether the absolute path is dir or lies below it, by name.
// A dir that is not absolute contains nothing.
func contains(dir, path string) bool {
	if !filepath.IsAbs(dir) {
		return false
	}
	rel, err := filepath.Rel(dir, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
