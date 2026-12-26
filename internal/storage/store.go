package storage

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	jsonv2 "encoding/json/v2"
	"errors"
	"maps"
	"math"
	"os"
	"slices"
	"sync"

	"github.com/miron4dev/alisa-ha-adapter/internal/config"
	"github.com/miron4dev/alisa-ha-adapter/internal/device"
)

type boundaryError string

func (e boundaryError) Error() string        { return string(e) }
func (boundaryError) SafeTransportBoundary() {}

var (
	// ErrBusy reports that another process already holds a storage directory lock.
	ErrBusy = errors.New("storage is locked by another writer")
	// ErrInvalid reports missing, tampered, rolled-back, unwritable, or revoking storage.
	ErrInvalid error = boundaryError("storage missing, invalid, unclean or unwritable; check permissions and offline recovery procedure")
	// ErrData reports a schema or quota violation in an attempted update.
	ErrData = errors.New("invalid or oversized storage update")

	errDirectory = errors.New("storage requires separate, writable, owner-only directories (0700); check permissions and offline recovery procedure")
	errCommit    = errors.New("storage commit failed; keep offline and follow offline recovery procedure")
	errClosed    = errors.New("storage closed")
)

const (
	version        = 1
	maxStateBytes  = 16 << 20
	maxRecordBytes = 1024

	markerClean    = "clean"
	markerRevoking = "revoking"
)

// Snapshot is the verified durable state at one monotonically increasing revision.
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

// Store serializes access to an open installation and caches the verified
// snapshot in memory. Ordinary crashes between atomic commits leave a clean
// pair on disk and restart cleanly; interrupted revocations leave a "revoking"
// marker and require offline recovery.
type Store struct {
	mu                  sync.Mutex
	state, installation directory
	current             record
	currentRaw          []byte
	stateInfo           os.FileInfo
	cached              Snapshot
	syncFile            func(*os.File) error

	// Admission must stay responsive even while a writer holds mu for I/O.
	gate      sync.Mutex
	stopping  bool
	work      sync.WaitGroup
	closed    chan struct{}
	closeOnce sync.Once
	failed    chan struct{}
	err       error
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
	if err := s.commit(context.Background(), fresh(), true, false); err != nil {
		return err
	}
	return s.verifyDisk()
}

func fresh() Snapshot {
	v := Snapshot{Version: version, Revision: 1}
	_, _ = rand.Read(v.InstallationID[:])
	return v
}

// Open verifies a clean, matching pair of storage files and caches the verified
// snapshot in memory. No listener, HA connection or delivery may start before this.
func Open(c *config.Config) (*Store, error) {
	s, err := acquire(c)
	if err != nil {
		return nil, err
	}
	if err = s.verifyDisk(); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

// Read returns an independent copy of the verified snapshot after checking
// live directory protection and record integrity.
// Use PendingNotifications for delivery, including retries.
func (s *Store) Read(ctx context.Context) (Snapshot, error) {
	if err := ctx.Err(); err != nil {
		return Snapshot{}, err
	}
	if err := s.admit(); err != nil {
		return Snapshot{}, err
	}
	defer s.work.Done()
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.checkLive()
}

// Update runs change under the writer lock on a private copy. The callback
// must not re-enter Store. Returning an error aborts without writing.
// Replacing or unlinking a grant discards all link-scoped work in this
// commit. A replacement needs a new generation and fresh credentials.
// Enqueue work for a replacement link in a subsequent transaction.
func (s *Store) Update(ctx context.Context, change func(*Data) error) error {
	return s.update(ctx, func(v *Snapshot) error {
		*v = cloneSnapshot(*v)
		return change(&v.Data)
	})
}

// UpdateGrant runs a grant-only transaction without copying replay history,
// action records or notification queues for rejected credentials. Returning
// an error leaves the pair untouched. A same-generation rotation records
// the previous refresh digest before the new credentials become visible.
func (s *Store) UpdateGrant(ctx context.Context, change func(*GrantTransaction) error) error {
	return s.update(ctx, func(v *Snapshot) error {
		old := v.Data.Grant
		tx := newGrantTransaction(old, v.Data.Notifications.Descriptor)
		if err := change(&tx); err != nil {
			return err
		}
		next := tx.Grant
		if next != nil {
			if len(next.Spent) != 0 {
				return ErrData
			}
			if old != nil && next.Generation == old.Generation {
				if next.Access == old.Access && next.Refresh == old.Refresh &&
					next.AccessExpires == old.AccessExpires && next.RefreshExpires == old.RefreshExpires &&
					next.Binding == old.Binding && next.ConsumedCode == old.ConsumedCode {
					// Same-generation descriptor baseline update without rotating credentials.
					if tx.Descriptor == v.Data.Notifications.Descriptor {
						return ErrData
					}
					next.Spent = slices.Clone(old.Spent)
				} else {
					if len(old.Spent) >= MaxSpent || !next.rotates(old) {
						return ErrData
					}
					next.Spent = make([]Digest, len(old.Spent)+1)
					copy(next.Spent, old.Spent)
					next.Spent[len(old.Spent)] = old.Refresh
				}
				v.Data.Notifications.Descriptor = tx.Descriptor
			}
		}
		v.Data.Grant = next
		return nil
	})
}

// The internal callback receives a shallow snapshot. Copy any reference
// fields before exposing them to a caller or mutating them in place.
func (s *Store) update(ctx context.Context, change func(*Snapshot) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.admit(); err != nil {
		return err
	}
	defer s.work.Done()
	s.mu.Lock()
	defer s.mu.Unlock()
	v, err := s.liveSnapshot()
	if err != nil {
		return err
	}
	old := v.Data.Grant
	if err := change(&v); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	next := v.Data.Grant
	revoking := old != nil && (next == nil || next.Binding != old.Binding || next.Generation != old.Generation)
	if revoking {
		if next != nil && (next.Generation == old.Generation || next.reusesCredential(old)) {
			return ErrData
		}
		v.Data.Requests = nil
		v.Data.Notifications = Notifications{}
		if next != nil {
			replacement := *next
			replacement.Spent = nil
			v.Data.Grant = &replacement
		}
	}
	v.Revision++
	return s.commit(ctx, v, false, revoking)
}

// PendingNotifications checks the active link and compiled mappings before
// each delivery attempt and on restart, even if the queue is empty.
// Persist removals before returning any eligible work
// so reverting a configuration cannot resurrect a discarded projection.
// The caller must serialize this check and transport handoff with revocation.
// Never reuse a previous result after waiting or scheduling a retry.
func (s *Store) PendingNotifications(ctx context.Context, binding, generation Digest, registry *device.Registry) ([]Notification, error) {
	if registry == nil {
		return nil, ErrData
	}
	return s.PendingNotificationsFor(ctx, binding, generation, func(id string) (string, bool) {
		d, err := registry.Lookup(id)
		if err != nil {
			return "", false
		}
		return d.Fingerprint(), true
	})
}

// PendingNotificationsFor checks the active link and validates each queued or
// accepted notification against mappingFor(deviceID). Use this directly in
// Broker mode where mapping fingerprints come from the Broker rather than
// device.Registry.Fingerprint.
func (s *Store) PendingNotificationsFor(ctx context.Context, binding, generation Digest, mappingFor func(deviceID string) (string, bool)) ([]Notification, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if mappingFor == nil {
		return nil, ErrData
	}
	if err := s.admit(); err != nil {
		return nil, err
	}
	defer s.work.Done()
	s.mu.Lock()
	defer s.mu.Unlock()
	v, err := s.checkLive()
	if err != nil {
		return nil, err
	}
	g := v.Data.Grant
	if g == nil || g.Binding != binding || g.Generation != generation {
		return nil, nil
	}
	n := &v.Data.Notifications
	queued, accepted := len(n.Queue), len(n.Accepted)
	obsolete := func(id string, p MappedProjection) bool {
		want, ok := mappingFor(id)
		return !ok || want == "" || want != p.Mapping
	}
	maps.DeleteFunc(n.Accepted, obsolete)
	n.Queue = slices.DeleteFunc(n.Queue, func(event Notification) bool {
		return obsolete(event.Device, event.MappedProjection)
	})
	if len(n.Queue) != queued || len(n.Accepted) != accepted {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		v.Revision++
		if err := s.commit(ctx, v, false, false); err != nil {
			return nil, err
		}
	}
	return n.Queue, nil
}

func marshalJSON(value any) ([]byte, error) {
	return jsonv2.Marshal(value, jsonv2.Deterministic(true))
}

// strictUnmarshal uses encoding/json/v2 with RejectUnknownMembers so duplicate
// names, unknown or mis-cased fields, invalid UTF-8 and trailing data are rejected
// without pinning storage format to byte-for-byte Go encoder stability.
func strictUnmarshal(data []byte, dst any) error {
	return jsonv2.Unmarshal(data, dst, jsonv2.RejectUnknownMembers(true))
}

func (s *Store) verifyDisk() error {
	if err := s.failure(); err != nil {
		return err
	}
	raw, _, err := s.installation.read(maxRecordBytes)
	if err != nil {
		return s.fail(err)
	}
	var r record
	if strictUnmarshal(raw, &r) != nil || r.Version != version || r.InstallationID == (Digest{}) ||
		r.Revision == 0 || r.Revision == math.MaxUint64 {
		return s.fail(ErrInvalid)
	}
	// Startup and steady-state verification both require a clean marker.
	// Once open, pin the complete last committed record.
	if s.current.Revision == 0 && r.Marker != markerClean || s.current.Revision != 0 && r != s.current {
		return s.fail(ErrInvalid)
	}
	data, stateInfo, err := s.state.read(maxStateBytes)
	if err != nil {
		return s.fail(err)
	}
	var v Snapshot
	if sha256.Sum256(data) != r.Digest || strictUnmarshal(data, &v) != nil || v.Version != version ||
		v.InstallationID != r.InstallationID || v.Revision != r.Revision || !v.Data.valid() {
		return s.fail(ErrInvalid)
	}
	s.current = r
	s.currentRaw = raw
	s.stateInfo = stateInfo
	s.cached = cloneSnapshot(v)
	return nil
}

// checkLive verifies directory permissions, record bytes (<=1 KiB), and state
// file metadata against the pinned commit, then returns an independent copy of
// the cached snapshot without re-reading or re-parsing state.json.
func (s *Store) checkLive() (Snapshot, error) {
	v, err := s.liveSnapshot()
	if err != nil {
		return Snapshot{}, err
	}
	return cloneSnapshot(v), nil
}

// liveSnapshot returns a read-only view under the writer lock.
func (s *Store) liveSnapshot() (Snapshot, error) {
	if err := s.failure(); err != nil {
		return Snapshot{}, err
	}
	if !s.state.protected() || !s.installation.protected() {
		return Snapshot{}, s.fail(errDirectory)
	}
	raw, _, err := s.installation.read(maxRecordBytes)
	if err != nil {
		return Snapshot{}, s.fail(err)
	}
	if !bytes.Equal(raw, s.currentRaw) {
		return Snapshot{}, s.fail(ErrInvalid)
	}
	if !s.state.absent(s.state.temporary()) {
		return Snapshot{}, s.fail(ErrInvalid)
	}
	info, err := s.state.root.Lstat(s.state.name)
	if err != nil || info.Mode() != 0o600 || !owned(info) ||
		!os.SameFile(info, s.stateInfo) || info.Size() != s.stateInfo.Size() ||
		!info.ModTime().Equal(s.stateInfo.ModTime()) {
		return Snapshot{}, s.fail(ErrInvalid)
	}
	return s.cached, nil
}

func (s *Store) commit(ctx context.Context, v Snapshot, initial, revokeFirst bool) error {
	if err := s.failure(); err != nil {
		return err
	}
	if v.Revision == math.MaxUint64 {
		return s.fail(errCommit)
	}
	if !v.Data.valid() {
		return ErrData
	}
	data, err := marshalJSON(v)
	if err != nil || len(data) > maxStateBytes {
		return ErrData
	}
	next := record{
		Version: version, InstallationID: v.InstallationID, Revision: v.Revision,
		Digest: sha256.Sum256(data), Marker: markerClean,
	}
	raw, err := marshalJSON(next)
	if err != nil || len(raw) > maxRecordBytes {
		return s.fail(errCommit)
	}
	if revokeFirst {
		// Phase 1: durably mark "revoking" before mutating state so any crash,
		// cancellation, or flush error during grant invalidation or replacement
		// fails closed until offline recovery.
		if err := s.mark(markerRevoking); err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return s.fail(errCommit)
		}
	}
	// A failed approval change must not leave the previous, possibly
	// wider range looking clean. Preserve its staging file for recovery.
	approvalsChanged := !maps.Equal(s.cached.Data.Approvals, v.Data.Approvals)
	if err = s.replace(s.state, data, initial, approvalsChanged); err != nil {
		return s.fail(err)
	}
	if err = s.replace(s.installation, raw, initial, false); err != nil {
		if revokeFirst {
			// Rename may already have published "clean" when the final
			// directory sync fails. Restore the revoking marker while we
			// still hold both locks. Failure is terminal either way.
			_ = s.mark(markerRevoking)
		}
		return s.fail(err)
	}
	info, err := s.state.root.Lstat(s.state.name)
	if err != nil || info.Mode() != 0o600 || !owned(info) || info.Size() != int64(len(data)) {
		if revokeFirst {
			_ = s.mark(markerRevoking)
		}
		return s.fail(ErrInvalid)
	}
	s.current = next
	s.currentRaw = raw
	s.stateInfo = info
	s.cached = cloneSnapshot(v)
	return nil
}
