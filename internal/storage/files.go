//go:build unix

package storage

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"github.com/miron4dev/alisa-ha-adapter/internal/config"
)

const posixWOK = 2 // POSIX access(2) write permission bit (W_OK).

// Lock directory inodes, which survive replacement of the files they contain.
// Keep all record operations relative to the roots checked by config.
type directory struct {
	root *os.Root
	lock *os.File
	name string
}

func acquire(c *config.Config) (*Store, error) {
	state, installation, err := c.OpenStorageDirs()
	if err != nil {
		return nil, err
	}
	s := &Store{
		state:        directory{root: state, name: "state.json"},
		installation: directory{root: installation, name: "installation.json"},
		syncFile:     (*os.File).Sync,
		failed:       make(chan struct{}),
		closed:       make(chan struct{}),
	}
	for _, d := range []*directory{&s.state, &s.installation} {
		d.lock, err = d.root.Open(".")
		if err != nil || !d.protected() {
			s.Close()
			return nil, errDirectory
		}
		if err = syscall.Flock(int(d.lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
			s.Close()
			if errors.Is(err, syscall.EWOULDBLOCK) {
				return nil, ErrBusy
			}
			return nil, errDirectory
		}
	}
	// Check both roles under both locks, before even recovery can mutate
	// either directory. A mixed pair may contain two live installations.
	if !s.state.absent(s.installation.name, s.installation.temporary()) ||
		!s.installation.absent(s.state.name, s.state.temporary()) {
		s.Close()
		return nil, errors.New("conflicting storage roles; check state_dir and installation_dir before offline recovery")
	}
	return s, nil
}

func (d directory) absent(names ...string) bool {
	for _, name := range names {
		if _, err := d.root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			return false
		}
	}
	return true
}

func (d directory) close() {
	if d.lock != nil {
		_ = d.lock.Close()
	}
	if d.root != nil {
		_ = d.root.Close()
	}
}

func owned(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	return int(stat.Uid) == os.Geteuid() && (info.IsDir() || stat.Nlink == 1)
}

func (d directory) protected() bool {
	info, err := d.lock.Stat()
	if err != nil || info.Mode() != os.ModeDir|0o700 || !owned(info) {
		return false
	}
	path := filepath.Clean(d.root.Name())
	current, err := os.Lstat(path)
	return err == nil && current.IsDir() && os.SameFile(info, current) && syscall.Access(path, posixWOK) == nil
}

func (d directory) empty() bool {
	handle, err := d.root.Open(".")
	if err != nil {
		return false
	}
	defer func() { _ = handle.Close() }()
	_, err = handle.Readdirnames(1)
	return errors.Is(err, io.EOF)
}

func (d directory) temporary() string { return "." + d.name + ".tmp" }

func (d directory) read(limit int64) ([]byte, os.FileInfo, error) {
	if !d.protected() {
		return nil, nil, errDirectory
	}
	// A leftover staging file would prevent the next exclusive creation.
	// Never remove it on startup or assume a previous commit finished.
	if !d.absent(d.temporary()) {
		return nil, nil, ErrInvalid
	}
	info, err := d.root.Lstat(d.name)
	if err != nil || info.Mode() != 0o600 || !owned(info) || info.Size() > limit {
		return nil, nil, ErrInvalid
	}
	// Require write access even on startup, including on read-only mounts.
	f, err := d.root.OpenFile(d.name, os.O_RDWR|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, ErrInvalid
	}
	defer func() { _ = f.Close() }()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return nil, nil, ErrInvalid
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) != info.Size() {
		return nil, nil, ErrInvalid
	}
	return data, opened, nil
}

func (s *Store) stage(d directory, data []byte, failClosed bool) (*os.File, error) {
	if !d.protected() {
		return nil, errDirectory
	}
	tmp := d.temporary()
	f, err := d.root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, errCommit
	}
	created, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, errCommit
	}
	if _, err = f.Write(data); err == nil {
		err = s.syncFile(f)
	}
	staged, statErr := d.root.Lstat(tmp)
	if statErr != nil || !os.SameFile(created, staged) {
		_ = f.Close()
		return nil, errCommit
	}
	if err != nil || !d.protected() || staged.Mode() != 0o600 || !owned(staged) {
		_ = f.Close()
		if failClosed {
			// Preserve the staging file during Phase 1 revocation so any
			// subsequent start fails closed until offline recovery completes.
			_ = s.syncFile(d.lock)
		} else {
			_ = d.root.Remove(tmp)
		}
		return nil, errCommit
	}
	return f, nil
}

// Publish a fully flushed file on the same filesystem. During init, link
// instead of renaming so even a racing creator cannot be overwritten.
func (s *Store) replace(d directory, data []byte, initial, failClosed bool) error {
	f, err := s.stage(d, data, failClosed)
	if err != nil {
		return err
	}
	if f.Close() != nil {
		return errCommit
	}
	tmp := d.temporary()
	if initial {
		err = d.root.Link(tmp, d.name)
	} else {
		err = d.root.Rename(tmp, d.name)
	}
	if initial || (err != nil && !failClosed) {
		if removeErr := d.root.Remove(tmp); removeErr != nil {
			return errCommit
		}
	}
	if err != nil {
		if failClosed {
			_ = s.syncFile(d.lock)
		}
		return errCommit
	}
	if s.syncFile(d.lock) != nil {
		return errCommit
	}
	return nil
}
