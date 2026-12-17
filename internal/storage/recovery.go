package storage

import (
	"context"
	"errors"
	"os"

	"github.com/miron4dev/alisa-ha-adapter/internal/config"
)

// Recover is destructive. The offline CLI must obtain explicit confirmation
// before calling it. Never trust or deserialize any recovered application data.
func Recover(c *config.Config) error {
	s, err := acquire(c)
	if err != nil {
		return err
	}
	defer s.Close()
	return s.reset()
}

func (s *Store) reset() error {
	// Invalidate even a matching, clean restored pair before removing stale
	// staging files. Otherwise clearing the last temp could revive a link.
	d := s.installation
	if err := d.discard(d.name); err != nil || s.syncFile(d.lock) != nil {
		return errCommit
	}
	if err := d.discard(cleanStage); err != nil {
		return err
	}
	for _, dir := range []directory{d, s.state} {
		if err := dir.discard(dir.temporary()); err != nil {
			return err
		}
	}
	s.current.Marker = "running"
	// commit flushes each directory and verifies the exact new pair.
	if err := s.commit(fresh(), false); err != nil {
		return err
	}
	return s.mark(context.Background(), "clean")
}

// Remove only known adapter files, never subdirectories or link targets.
func (d directory) discard(name string) error {
	if !d.protected() {
		return errDirectory
	}
	info, err := d.root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || !info.Mode().IsRegular() || d.root.Remove(name) != nil {
		return errCommit
	}
	return nil
}
