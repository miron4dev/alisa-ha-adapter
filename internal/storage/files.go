package storage

import (
	"bytes"
	"context"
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
		writeFinal:   (*os.File).Write,
		failed:       make(chan struct{}),
	}
	s.ctx, s.cancel = context.WithCancel(context.Background())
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
	if !s.state.absent(s.installation.name, s.installation.temporary(), cleanStage) ||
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
	if !d.absent(d.temporary()) || (d.name == "installation.json" && !d.absent(cleanStage)) {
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

func (s *Store) stage(d directory, data []byte, flags int) (*os.File, error) {
	if !d.protected() {
		return nil, errDirectory
	}
	tmp := d.temporary()
	f, err := d.root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY|flags, 0600)
	if err != nil {
		return nil, errCommit
	}
	created, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, errCommit
	}
	if _, err = f.Write(data); err == nil {
		err = s.syncFile(f)
	}
	staged, statErr := d.root.Lstat(tmp)
	if statErr != nil || !os.SameFile(created, staged) {
		f.Close()
		return nil, errCommit
	}
	if err != nil || !d.protected() || staged.Mode() != 0600 || !owned(staged) {
		f.Close()
		d.root.Remove(tmp)
		return nil, errCommit
	}
	return f, nil
}

// Publish a fully flushed file on the same filesystem. During init, link
// instead of renaming so even a racing creator cannot be overwritten.
func (s *Store) replace(d directory, data []byte, initial bool) error {
	f, err := s.stage(d, data, 0)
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

const cleanStage = ".installation.json.clean"

// The fresh record stays incomplete through every directory mutation and
// flush. Only the synchronous append of the closing JSON delimiter commits
// it. Never append to the old record or reopen a path for the final write.
func (s *Store) publishClean(ctx context.Context, data []byte) error {
	d := s.installation
	last := len(data) - 1
	if last < 0 || data[last] != '}' {
		return errCommit
	}
	f, err := s.stage(d, data[:last], os.O_SYNC|os.O_APPEND)
	if err != nil {
		return err
	}
	defer f.Close()
	tmp := d.temporary()
	if ctx.Err() != nil || d.root.Link(tmp, cleanStage) != nil {
		return errCommit
	}
	if d.root.Rename(cleanStage, d.name) != nil || s.syncFile(d.lock) != nil {
		return errCommit
	}
	if ctx.Err() != nil || d.root.Remove(tmp) != nil || s.syncFile(d.lock) != nil {
		return errCommit
	}
	prefix, err := d.read(maxRecordBytes)
	if err != nil || !bytes.Equal(prefix, data[:last]) {
		return errCommit
	}
	opened, statErr := f.Stat()
	published, err := d.root.Lstat(d.name)
	if statErr != nil || err != nil || !os.SameFile(opened, published) || ctx.Err() != nil {
		return errCommit
	}
	// The byte may be visible even when the synchronous write reports EIO.
	// Keep both locks until a durable startup block has been attempted.
	if n, err := s.writeFinal(f, data[last:]); err != nil || n != 1 {
		return s.quarantine(f)
	}
	return nil
}

func (s *Store) quarantine(record *os.File) error {
	d := s.installation
	if d.root.Rename(d.name, d.temporary()) == nil {
		if s.syncFile(d.lock) == nil {
			return errCommit
		}
	} else if record.Chmod(0400) == nil && s.syncFile(record) == nil {
		return errCommit
	}

	// The installation volume may have become read-only. Link the already
	// durable state at the reserved staging name without overwriting anything.
	// Startup rejects both the leftover name and the additional hard link.
	// Only offline recovery removes it, after invalidating the old record.
	d = s.state
	if d.root.Link(d.name, d.temporary()) != nil || s.syncFile(d.lock) != nil {
		return errQuarantine
	}
	return errCommit
}
