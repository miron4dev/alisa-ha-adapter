package storage

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"github.com/miron4dev/alisa-ha-adapter/internal/config"
)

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
	return s, nil
}

func (d directory) close() {
	if d.lock != nil {
		d.lock.Close()
	}
	d.root.Close()
}

func owned(info os.FileInfo) bool {
	stat := info.Sys().(*syscall.Stat_t)
	return int(stat.Uid) == os.Geteuid() && (info.IsDir() || stat.Nlink == 1)
}

func (d directory) protected() bool {
	info, err := d.lock.Stat()
	if err != nil || info.Mode() != os.ModeDir|0700 || !owned(info) {
		return false
	}
	path := filepath.Clean(d.root.Name())
	current, err := os.Lstat(path)
	return err == nil && current.IsDir() && os.SameFile(info, current) && syscall.Access(path, 2) == nil
}

func (d directory) empty() bool {
	_, err := d.lock.Readdirnames(1)
	return err == io.EOF
}

func (d directory) temporary() string { return "." + d.name + ".tmp" }

func (d directory) read(limit int64) ([]byte, error) {
	if !d.protected() {
		return nil, errDirectory
	}
	// A leftover staging file would prevent the next exclusive creation.
	// Never remove it on startup or assume a previous commit finished.
	if _, err := d.root.Lstat(d.temporary()); !errors.Is(err, os.ErrNotExist) {
		return nil, ErrInvalid
	}
	info, err := d.root.Lstat(d.name)
	if err != nil || info.Mode() != 0600 || !owned(info) || info.Size() > limit {
		return nil, ErrInvalid
	}
	// Require write access even on startup, including on read-only mounts.
	f, err := d.root.OpenFile(d.name, os.O_RDWR|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, ErrInvalid
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return nil, ErrInvalid
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) != info.Size() {
		return nil, ErrInvalid
	}
	return data, nil
}

// Publish a fully flushed file on the same filesystem. During init, link
// instead of renaming so even a racing creator cannot be overwritten.
func (s *Store) replace(d directory, data []byte, initial bool) error {
	if !d.protected() {
		return errDirectory
	}
	tmp := d.temporary()
	f, err := d.root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return errCommit
	}
	created, err := f.Stat()
	if err != nil {
		f.Close()
		return errCommit
	}
	if _, err = f.Write(data); err == nil {
		err = s.syncFile(f)
	}
	closeErr := f.Close()
	staged, statErr := d.root.Lstat(tmp)
	if statErr != nil || !os.SameFile(created, staged) {
		return errCommit
	}
	if err != nil || closeErr != nil || !d.protected() || staged.Mode() != 0600 || !owned(staged) {
		d.root.Remove(tmp)
		return errCommit
	}
	if initial {
		err = d.root.Link(tmp, d.name)
	} else {
		err = d.root.Rename(tmp, d.name)
	}
	if initial || err != nil {
		if removeErr := d.root.Remove(tmp); removeErr != nil {
			return errCommit
		}
	}
	if err != nil || s.syncFile(d.lock) != nil {
		return errCommit
	}
	return nil
}
