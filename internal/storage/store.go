// Package storage owns the adapter's paired state and installation record.
package storage

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"maps"
	"math"
	"os"
	"slices"
	"sync"

	"github.com/miron4dev/alisa-ha-adapter/internal/config"
	"github.com/miron4dev/alisa-ha-adapter/internal/device"
)

var (
	ErrBusy       = errors.New("storage is locked by another writer")
	ErrInvalid    = errors.New("storage missing, invalid, unclean or unwritable; check permissions and offline recovery procedure")
	ErrData       = errors.New("invalid or oversized storage update")
	errDirectory  = errors.New("storage requires separate, writable, owner-only directories (0700); check permissions and offline recovery procedure")
	errCommit     = errors.New("storage commit failed; keep offline and follow offline recovery procedure")
	errQuarantine = errors.New("storage commit failed and quarantine is unconfirmed; do not restart even if storage looks clean; perform offline recovery")
	errClosed     = errors.New("storage closed")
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

// Store serializes access to a running installation. Shutdown is the only
// way to finish a run cleanly. Close alone leaves the running marker intact.
type Store struct {
	mu                  sync.Mutex
	state, installation directory
	current             record
	syncFile            func(*os.File) error
	writeFinal          func(*os.File, []byte) (int, error)

	// Admission must stay responsive even while a writer holds mu for I/O.
	gate     sync.Mutex
	stopping bool
	work     sync.WaitGroup
	ctx      context.Context
	cancel   context.CancelFunc
	failed   chan struct{}
	err      error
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
	s.current.Marker = "clean"
	return s.commit(fresh(), true)
}

func fresh() Snapshot {
	v := Snapshot{Version: version, Revision: 1}
	rand.Read(v.InstallationID[:])
	return v
}

// Open returns only after verifying a clean pair and durably marking it
// running. No listener, HA connection or delivery may start before this.
func Open(c *config.Config) (*Store, error) {
	s, err := acquire(c)
	if err != nil {
		return nil, err
	}
	if err = s.start(); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

// Read returns an independent snapshot after verifying both files anew.
// Use PendingNotifications for delivery, including retries.
func (s *Store) Read() (Snapshot, error) {
	if err := s.admit(); err != nil {
		return Snapshot{}, err
	}
	defer s.work.Done()
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.verify()
}

// Update runs change under the writer lock on a private copy. The callback
// must not re-enter Store. Returning an error aborts without writing.
// Replacing or unlinking a grant discards all link-scoped work in this
// commit. A replacement needs a new generation and fresh credentials.
// Enqueue work for a replacement link in a subsequent transaction.
func (s *Store) Update(change func(*Data) error) error {
	if err := s.admit(); err != nil {
		return err
	}
	defer s.work.Done()
	return s.update(change)
}

func (s *Store) update(change func(*Data) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, err := s.verify()
	if err != nil {
		return err
	}
	// Isolate the original credentials even if change edits the grant or
	// overwrites its spent-token slice in place.
	old := v.Data.Grant
	if old != nil {
		draft := *old
		draft.Spent = slices.Clone(old.Spent)
		v.Data.Grant = &draft
	}
	if err = change(&v.Data); err != nil {
		return err
	}
	next := v.Data.Grant
	if old != nil && (next == nil || next.Binding != old.Binding || next.Generation != old.Generation) {
		if next != nil && (next.Generation == old.Generation || next.reusesCredential(old)) {
			return ErrData
		}
		v.Data.Requests = nil
		v.Data.Notifications = Notifications{}
		if next != nil {
			fresh := *next
			fresh.Spent = nil
			v.Data.Grant = &fresh
		}
	}
	v.Revision++
	return s.commit(v, false)
}

// PendingNotifications checks the active link and compiled mappings before
// each delivery attempt and on restart, even if the queue is empty.
// Persist removals before returning any eligible work
// so reverting a configuration cannot resurrect a discarded projection.
// The caller must serialize this check and transport handoff with revocation.
// Never reuse a previous result after waiting or scheduling a retry.
func (s *Store) PendingNotifications(binding, generation Digest, registry *device.Registry) ([]Notification, error) {
	if err := s.admit(); err != nil {
		return nil, err
	}
	defer s.work.Done()
	s.mu.Lock()
	defer s.mu.Unlock()
	v, err := s.verify()
	if err != nil {
		return nil, err
	}
	g := v.Data.Grant
	if g == nil || g.Binding != binding || g.Generation != generation {
		return nil, nil
	}
	if registry == nil {
		return nil, ErrData
	}
	n := &v.Data.Notifications
	queued, accepted := len(n.Queue), len(n.Accepted)
	obsolete := func(id string, p MappedProjection) bool {
		d, err := registry.Lookup(id)
		return err != nil || d.Fingerprint() != p.Mapping
	}
	maps.DeleteFunc(n.Accepted, obsolete)
	n.Queue = slices.DeleteFunc(n.Queue, func(event Notification) bool {
		return obsolete(event.Device, event.MappedProjection)
	})
	if len(n.Queue) != queued || len(n.Accepted) != accepted {
		v.Revision++
		if err := s.commit(v, false); err != nil {
			return nil, err
		}
	}
	return n.Queue, nil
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
	if err := s.failure(); err != nil {
		return Snapshot{}, err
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
	if err := s.failure(); err != nil {
		return err
	}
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
