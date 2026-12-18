package config

import (
	"errors"
	"os"
	"path/filepath"
)

var (
	errStorageOverlap = errors.New("installation_dir and state_dir must be separate, non-nested directories")
	errStorageOpen    = errors.New("state_dir and installation_dir must be existing, accessible absolute directories")
)

// OpenStorageDirs repeats the isolation check at open time. Storage callers
// must use the returned roots for I/O and close both when finished.
func (c *Config) OpenStorageDirs() (state, installation *os.Root, err error) {
	if !filepath.IsAbs(c.StateDir) || !filepath.IsAbs(c.InstallationDir) {
		return nil, nil, errStorageOpen
	}
	state, err = os.OpenRoot(c.StateDir)
	if err != nil {
		return nil, nil, errStorageOpen
	}
	installation, err = os.OpenRoot(c.InstallationDir)
	if err != nil {
		_ = state.Close()
		return nil, nil, errStorageOpen
	}
	if err = checkAncestors(state, installation); err == nil {
		err = checkAncestors(installation, state)
	}
	if err != nil {
		_ = state.Close()
		_ = installation.Close()
		return nil, nil, err
	}
	return state, installation, nil
}

// Compare filesystem identities along the resolved path, including the
// directory itself. Reject a path that no longer names the opened directory.
func checkAncestors(dir, other *os.Root) error {
	here, err := dir.Stat(".")
	if err != nil {
		return errStorageOpen
	}
	forbidden, err := other.Stat(".")
	if err != nil {
		return errStorageOpen
	}
	path, err := filepath.EvalSymlinks(dir.Name())
	if err != nil {
		return errStorageOpen
	}
	info, err := os.Stat(path)
	if err != nil || !os.SameFile(info, here) {
		return errStorageOpen
	}
	for {
		if os.SameFile(info, forbidden) {
			return errStorageOverlap
		}
		parent := filepath.Dir(path)
		if parent == path {
			return nil
		}
		path = parent
		info, err = os.Stat(path)
		if err != nil {
			return errStorageOpen
		}
	}
}
