// Package storage owns the adapter's paired state and installation record.
package storage

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"math"
	"os"
	"sync"

	"github.com/miron4dev/alisa-ha-adapter/internal/config"
)

var (
	ErrBusy      = errors.New("storage is locked by another writer")
	ErrInvalid   = errors.New("storage missing, invalid, unclean or unwritable; check permissions and offline recovery procedure")
	ErrData      = errors.New("invalid or oversized storage update")
	errDirectory = errors.New("storage requires separate, writable, owner-only directories (0700)")
	errCommit    = errors.New("storage commit failed; keep offline and check recovery procedure")
	errClosed    = errors.New("storage closed")
)

const (
	version        = 1
	maxStateBytes  = 16 << 20
	maxRecordBytes = 1024
)

type Snapshot struct {
	Version        int    `json:"version"`
	InstallationID Digest `json:"installation_id"`
	Revision       uint64 `json:"revision"`
	Data           Data   `json:"data"`
}

type record struct {
	Version        int    `json:"version"`
	InstallationID Digest `json:"installation_id"`
	Revision       uint64 `json:"revision"`
	Digest         Digest `json:"sha256"`
	Marker         string `json:"marker"`
}

// Store serializes all access and holds both exclusive locks until Close.
type Store struct {
	mu                  sync.Mutex
	state, installation directory
	current             record
	failed              chan struct{}
	err                 error
	syncFile            func(*os.File) error
}

// Init provisions a new, unlinked installation. It never repairs or resets one.
func Init(c *config.Config) error {
	s, err := acquire(c)
	if err != nil {
		return err
	}
	defer s.Close()
	if !s.state.empty() || !s.installation.empty() {
		return errors.New("init requires two empty storage directories")
	}
	v := Snapshot{Version: version, Revision: 1}
	rand.Read(v.InstallationID[:])
	s.current.Marker = "clean"
	return s.commit(v, true)
}

// Open verifies a clean pair without changing either file.
func Open(c *config.Config) (*Store, error) {
	s, err := acquire(c)
	if err != nil {
		return nil, err
	}
	if _, err = s.verify(); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

// Close releases both locks. It never writes a lifecycle marker.
func (s *Store) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err == errClosed {
		return
	}
	s.err = errClosed
	s.installation.close()
	s.state.close()
}

// Failed closes on the first storage failure. A failed store cannot resume.
func (s *Store) Failed() <-chan struct{} { return s.failed }

func (s *Store) fail(err error) error {
	s.err = err
	close(s.failed)
	return err
}

// Read returns an independent snapshot after verifying both files anew.
func (s *Store) Read() (Snapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.verify()
}

// Update runs change under the writer lock on a private copy. The callback
// must not re-enter Store. Returning an error aborts without writing.
func (s *Store) Update(change func(*Data) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, err := s.verify()
	if err != nil {
		return err
	}
	if err = change(&v.Data); err != nil {
		return err
	}
	v.Revision++
	return s.commit(v, false)
}

// The exact representation is part of the schema. Round-tripping rejects
// duplicate, unknown, mis-cased or missing fields and trailing data.
func canonical(data []byte, dst any) bool {
	if json.Unmarshal(data, dst) != nil {
		return false
	}
	enc, err := json.Marshal(dst)
	return err == nil && bytes.Equal(enc, data)
}

func (s *Store) verify() (Snapshot, error) {
	if s.err != nil {
		return Snapshot{}, s.err
	}
	raw, err := s.installation.read(maxRecordBytes)
	if err != nil {
		return Snapshot{}, s.fail(err)
	}
	var r record
	if !canonical(raw, &r) || r.Version != version || r.InstallationID == (Digest{}) ||
		r.Revision == 0 || r.Revision == math.MaxUint64 {
		return Snapshot{}, s.fail(ErrInvalid)
	}
	// Startup requires clean. Once open, pin the complete last commit,
	// including the marker owned by the lifecycle protocol.
	if s.current.Revision == 0 && r.Marker != "clean" || s.current.Revision != 0 && r != s.current {
		return Snapshot{}, s.fail(ErrInvalid)
	}
	data, err := s.state.read(maxStateBytes)
	if err != nil {
		return Snapshot{}, s.fail(err)
	}
	var v Snapshot
	if sha256.Sum256(data) != r.Digest || !canonical(data, &v) || v.Version != version ||
		v.InstallationID != r.InstallationID || v.Revision != r.Revision || !v.Data.valid() {
		return Snapshot{}, s.fail(ErrInvalid)
	}
	s.current = r
	return v, nil
}

func (s *Store) commit(v Snapshot, initial bool) error {
	if v.Revision == math.MaxUint64 {
		return s.fail(errCommit)
	}
	if !v.Data.valid() {
		return ErrData
	}
	data, err := json.Marshal(v)
	if err != nil || len(data) > maxStateBytes {
		return ErrData
	}
	next := record{
		Version: version, InstallationID: v.InstallationID, Revision: v.Revision,
		Digest: sha256.Sum256(data), Marker: s.current.Marker,
	}
	raw, err := json.Marshal(next)
	if err != nil {
		return s.fail(errCommit)
	}
	if err = s.replace(s.state, data, initial); err != nil {
		return s.fail(err)
	}
	if err = s.replace(s.installation, raw, initial); err != nil {
		return s.fail(err)
	}
	s.current = next
	_, err = s.verify()
	return err
}
