package newcode

import (
	"errors"
	"os"
	"path/filepath"
)

// Head returns the commit ID that HEAD names in the repository containing dir.
// It reads the ref files only: git is not run, so the checkout's configuration
// cannot affect the answer.
func Head(dir string) (string, error) {
	repo, err := discover(dir)
	if err != nil {
		return "", err
	}
	if st, err := os.Stat(filepath.Join(repo.commonDir, "reftable")); err == nil && st.IsDir() {
		return "", errors.New("the reftable ref backend is not supported")
	}
	return (&refStore{repo: repo}).resolve("HEAD")
}
