//go:build unix

package broker

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/internal/device"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/thermostat"
	"github.com/miron4dev/alisa-ha-adapter/internal/storage"
)

const (
	brokerStoreVersion = 1
	maxBrokerStateSize = 2 << 20
	maxBrokerInstSize  = 1 << 10
	posixWOK           = 2
	maxAdmittedSPKIs   = 2
)

var (
	// ErrStoreInvalid signals corrupted, torn, revoking, or uninitialized broker storage.
	ErrStoreInvalid = errors.New("broker storage is missing, corrupt, or requires offline recovery")
	// ErrStoreBusy signals another broker process holds the exclusive storage flock.
	ErrStoreBusy = errors.New("broker storage is locked by another process")
	// ErrStoreNotEmpty signals init was invoked on non-empty directories.
	ErrStoreNotEmpty = errors.New("broker storage directories must be empty for init")
)

// SPKIEntry records one admitted client public-key digest and optional rotation window.
type SPKIEntry struct {
	Expiry          int64 `json:"expiry,omitzero"`
	RotationStarted int64 `json:"rotation_started,omitzero"`
}

// MappingRecord retains monotonic device mapping generations even across removals.
type MappingRecord struct {
	Generation uint64         `json:"generation"`
	LastHash   storage.Digest `json:"last_hash"`
	Present    bool           `json:"present"`
}

// StoreData holds all durable Broker state (never writable by Adapter).
type StoreData struct {
	PendingTrust         bool                           `json:"pending_trust,omitzero"`
	FPKey                storage.Digest                 `json:"fp_key"`
	HAGeneration         uint64                         `json:"ha_generation"`
	LastHAIdentity       storage.Digest                 `json:"last_ha_identity"`
	Mappings             map[string]MappingRecord       `json:"mappings,omitempty"`
	AllowedSPKIs         map[string]SPKIEntry           `json:"allowed_spkis,omitempty"`
	ConfirmedThermostats map[string]storage.Digest      `json:"confirmed_thermostats,omitempty"`
	Approvals            map[string]thermostat.Approval `json:"approvals,omitempty"`
	WriteWindows         map[string][]int64             `json:"write_windows,omitempty"`
}

type brokerStateFile struct {
	Version        int            `json:"version"`
	InstallationID storage.Digest `json:"installation_id"`
	Revision       uint64         `json:"revision"`
	Data           StoreData      `json:"data"`
}

type brokerInstFile struct {
	Version        int            `json:"version"`
	InstallationID storage.Digest `json:"installation_id"`
	Revision       uint64         `json:"revision"`
	SHA256         storage.Digest `json:"sha256"`
	Marker         string         `json:"marker"`
}

// StoreSnapshot is an isolated deep copy of verified Broker store state.
type StoreSnapshot struct {
	InstallationID storage.Digest
	Revision       uint64
	Data           StoreData
}

func cloneStoreData(d StoreData) StoreData {
	out := StoreData{
		PendingTrust:         d.PendingTrust,
		FPKey:                d.FPKey,
		HAGeneration:         d.HAGeneration,
		LastHAIdentity:       d.LastHAIdentity,
		Mappings:             maps.Clone(d.Mappings),
		AllowedSPKIs:         maps.Clone(d.AllowedSPKIs),
		ConfirmedThermostats: maps.Clone(d.ConfirmedThermostats),
		Approvals:            maps.Clone(d.Approvals),
	}
	if d.WriteWindows != nil {
		out.WriteWindows = make(map[string][]int64, len(d.WriteWindows))
		for k, v := range d.WriteWindows {
			out.WriteWindows[k] = slices.Clone(v)
		}
	}
	return out
}

func (d StoreData) valid() bool {
	if d.FPKey == (storage.Digest{}) || d.HAGeneration == 0 || d.LastHAIdentity == (storage.Digest{}) {
		return false
	}
	if len(d.AllowedSPKIs) > maxAdmittedSPKIs {
		return false
	}
	for spkiHex, entry := range d.AllowedSPKIs {
		var dig storage.Digest
		if dig.UnmarshalText([]byte(spkiHex)) != nil || dig == (storage.Digest{}) {
			return false
		}
		if entry.Expiry < 0 || entry.RotationStarted < 0 {
			return false
		}
		if entry.Expiry == 0 && entry.RotationStarted != 0 {
			return false
		}
	}
	for id, m := range d.Mappings {
		if id == "" || m.Generation == 0 || m.LastHash == (storage.Digest{}) {
			return false
		}
	}
	for id, fp := range d.ConfirmedThermostats {
		if id == "" || fp == (storage.Digest{}) {
			return false
		}
	}
	for id, a := range d.Approvals {
		if id == "" {
			return false
		}
		if _, err := a.Validate(a.Limits); err != nil {
			return false
		}
	}
	for id, ts := range d.WriteWindows {
		if id == "" || len(ts) > 2048 {
			return false
		}
		for _, unix := range ts {
			if unix <= 0 {
				return false
			}
		}
	}
	return true
}

// ComputeHAIdentityHash computes the keyed HMAC of (normalized_ha_origin, ha_installation_id).
func ComputeHAIdentityHash(fpKey storage.Digest, origin, installID string) storage.Digest {
	mac := hmac.New(sha256.New, fpKey[:])
	_, _ = mac.Write([]byte("alisa-ha-broker/ha-identity/v1\x00"))
	_, _ = mac.Write([]byte(origin))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(installID))
	return storage.Digest(mac.Sum(nil))
}

// ComputeInstallationFP derives the keyed, generation-bound installation_fp (ADR-0007 §4).
func ComputeInstallationFP(fpKey storage.Digest, haGen uint64, origin, installID string) storage.Digest {
	mac := hmac.New(sha256.New, fpKey[:])
	_, _ = mac.Write([]byte("alisa-ha-broker/installation/v1\x00"))
	_, _ = mac.Write([]byte(strconv.FormatUint(haGen, 10)))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(origin))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(installID))
	return storage.Digest(mac.Sum(nil))
}

// ComputeMappingHash computes the keyed HMAC of one compiled device's HA binding.
func ComputeMappingHash(fpKey storage.Digest, d *device.Device) storage.Digest {
	mac := hmac.New(sha256.New, fpKey[:])
	_, _ = mac.Write([]byte("alisa-ha-broker/mapping-hash/v1\x00"))
	_, _ = mac.Write([]byte(d.ID()))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(d.Fingerprint()))
	return storage.Digest(mac.Sum(nil))
}

// ComputeMappingFP derives the keyed, generation-bound mapping_fp (ADR-0007 §4).
func ComputeMappingFP(fpKey storage.Digest, d *device.Device, mapGen uint64) storage.Digest {
	mac := hmac.New(sha256.New, fpKey[:])
	_, _ = mac.Write([]byte("alisa-ha-broker/mapping/v1\x00"))
	_, _ = mac.Write([]byte(d.ID()))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(strconv.FormatUint(mapGen, 10)))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(d.Fingerprint()))
	return storage.Digest(mac.Sum(nil))
}

type dirHandle struct {
	root *os.Root
	lock *os.File
	name string
}

func (d dirHandle) temporary() string { return "." + d.name + ".tmp" }

func (d dirHandle) close() {
	if d.lock != nil {
		_ = d.lock.Close()
	}
	if d.root != nil {
		_ = d.root.Close()
	}
}

func (d dirHandle) absent(names ...string) bool {
	for _, n := range names {
		if _, err := d.root.Lstat(n); !errors.Is(err, os.ErrNotExist) {
			return false
		}
	}
	return true
}

func ownedRegularOrDir(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	return int(st.Uid) == os.Geteuid() && (info.IsDir() || st.Nlink == 1)
}

func (d dirHandle) protected() bool {
	info, err := d.lock.Stat()
	if err != nil || info.Mode() != os.ModeDir|0o700 || !ownedRegularOrDir(info) {
		return false
	}
	path := filepath.Clean(d.root.Name())
	cur, err := os.Lstat(path)
	return err == nil && cur.IsDir() && os.SameFile(info, cur) && syscall.Access(path, posixWOK) == nil
}

func (d dirHandle) empty() bool {
	h, err := d.root.Open(".")
	if err != nil {
		return false
	}
	defer func() { _ = h.Close() }()
	_, err = h.Readdirnames(1)
	return errors.Is(err, io.EOF)
}

func (d dirHandle) discard(name string) error {
	if !d.protected() {
		return ErrStoreInvalid
	}
	info, err := d.root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || !info.Mode().IsRegular() || d.root.Remove(name) != nil {
		return ErrStoreInvalid
	}
	return nil
}

func (d dirHandle) readFile(limit int64) ([]byte, error) {
	if !d.protected() || !d.absent(d.temporary()) {
		return nil, ErrStoreInvalid
	}
	info, err := d.root.Lstat(d.name)
	if err != nil || info.Mode() != 0o600 || !ownedRegularOrDir(info) || info.Size() > limit {
		return nil, ErrStoreInvalid
	}
	f, err := d.root.OpenFile(d.name, os.O_RDWR|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, ErrStoreInvalid
	}
	defer func() { _ = f.Close() }()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return nil, ErrStoreInvalid
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) != info.Size() {
		return nil, ErrStoreInvalid
	}
	return data, nil
}

// Store owns the paired 0700 Broker persistence directories and atomic commits.
type Store struct {
	state        dirHandle
	installation dirHandle
	syncFile     func(*os.File) error

	mu          sync.Mutex
	snap        StoreSnapshot
	instBytes   []byte
	closedState bool
	failedState bool
	failed      chan struct{}
	failOnce    sync.Once
}

func acquireStore(c *Config) (*Store, error) {
	stateRoot, instRoot, err := c.openStorageDirs()
	if err != nil {
		return nil, err
	}
	s := &Store{
		state:        dirHandle{root: stateRoot, name: "state.json"},
		installation: dirHandle{root: instRoot, name: "installation.json"},
		syncFile:     (*os.File).Sync,
		failed:       make(chan struct{}),
	}
	for _, d := range []*dirHandle{&s.state, &s.installation} {
		d.lock, err = d.root.Open(".")
		if err != nil || !d.protected() {
			s.Close()
			return nil, ErrStoreInvalid
		}
		if err = syscall.Flock(int(d.lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
			s.Close()
			if errors.Is(err, syscall.EWOULDBLOCK) {
				return nil, ErrStoreBusy
			}
			return nil, ErrStoreInvalid
		}
	}
	if !s.state.absent(s.installation.name, s.installation.temporary()) ||
		!s.installation.absent(s.state.name, s.state.temporary()) {
		s.Close()
		return nil, ErrStoreInvalid
	}
	return s, nil
}

func randomDigest() (storage.Digest, error) {
	var d storage.Digest
	if _, err := rand.Read(d[:]); err != nil {
		return storage.Digest{}, err
	}
	return d, nil
}

func freshBrokerState(c *Config, reg *device.Registry) (brokerStateFile, error) {
	installID, err := randomDigest()
	if err != nil {
		return brokerStateFile{}, err
	}
	fpKey, err := randomDigest()
	if err != nil {
		return brokerStateFile{}, err
	}
	mappings := make(map[string]MappingRecord, len(reg.Devices()))
	for _, d := range reg.Devices() {
		mappings[d.ID()] = MappingRecord{
			Generation: 1,
			LastHash:   ComputeMappingHash(fpKey, d),
			Present:    true,
		}
	}
	return brokerStateFile{
		Version:        brokerStoreVersion,
		InstallationID: installID,
		Revision:       1,
		Data: StoreData{
			FPKey:                fpKey,
			HAGeneration:         1,
			LastHAIdentity:       ComputeHAIdentityHash(fpKey, c.HomeAssistant.URL, c.HomeAssistant.InstallationID),
			Mappings:             mappings,
			AllowedSPKIs:         map[string]SPKIEntry{},
			ConfirmedThermostats: map[string]storage.Digest{},
			Approvals:            map[string]thermostat.Approval{},
			WriteWindows:         map[string][]int64{},
		},
	}, nil
}

// InitStore initializes two empty 0700 Broker storage directories offline with
// an empty client allowlist and empty confirmed_thermostats (writes blocked).
func InitStore(c *Config, reg *device.Registry) error {
	s, err := acquireStore(c)
	if err != nil {
		return err
	}
	defer s.Close()
	if !s.state.empty() || !s.installation.empty() {
		return ErrStoreNotEmpty
	}
	sf, err := freshBrokerState(c, reg)
	if err != nil {
		return err
	}
	return s.commitLocked(sf, true, false)
}

// RecoverStore destructively resets Broker storage offline, rotating fp_key,
// clearing allowed_spkis and confirmed_thermostats (writes blocked until
// operator confirmation, and Adapter must re-link with Yandex).
func RecoverStore(c *Config, reg *device.Registry) error {
	s, err := acquireStore(c)
	if err != nil {
		return err
	}
	defer s.Close()
	if err := s.installation.discard(s.installation.name); err != nil || s.syncFile(s.installation.lock) != nil {
		return ErrStoreInvalid
	}
	for _, d := range []dirHandle{s.installation, s.state} {
		if err := d.discard(d.temporary()); err != nil {
			return ErrStoreInvalid
		}
	}
	sf, err := freshBrokerState(c, reg)
	if err != nil {
		return err
	}
	return s.commitLocked(sf, false, false)
}

// OpenStore opens and verifies existing clean Broker storage.
func OpenStore(c *Config) (*Store, error) {
	s, err := acquireStore(c)
	if err != nil {
		return nil, err
	}
	if err := s.loadAndVerifyLocked(); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) loadAndVerifyLocked() error {
	stateRaw, err := s.state.readFile(maxBrokerStateSize)
	if err != nil {
		return ErrStoreInvalid
	}
	instRaw, err := s.installation.readFile(maxBrokerInstSize)
	if err != nil {
		return ErrStoreInvalid
	}
	var sf brokerStateFile
	if err := jsonv2.Unmarshal(stateRaw, &sf, jsonv2.RejectUnknownMembers(true)); err != nil {
		return ErrStoreInvalid
	}
	var inf brokerInstFile
	if err := jsonv2.Unmarshal(instRaw, &inf, jsonv2.RejectUnknownMembers(true)); err != nil {
		return ErrStoreInvalid
	}
	if sf.Version != brokerStoreVersion || inf.Version != brokerStoreVersion ||
		sf.InstallationID == (storage.Digest{}) || sf.InstallationID != inf.InstallationID ||
		sf.Revision == 0 || sf.Revision != inf.Revision ||
		sf.Data.PendingTrust || inf.Marker != "clean" || sha256.Sum256(stateRaw) != inf.SHA256 || !sf.Data.valid() {
		return ErrStoreInvalid
	}
	s.snap = StoreSnapshot{
		InstallationID: sf.InstallationID,
		Revision:       sf.Revision,
		Data:           cloneStoreData(sf.Data),
	}
	s.instBytes = instRaw
	return nil
}

// Close releases the exclusive directory locks and roots.
func (s *Store) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closedState {
		return
	}
	s.closedState = true
	s.state.close()
	s.installation.close()
}

// Failed returns a channel closed once the store enters terminal failure.
func (s *Store) Failed() <-chan struct{} { return s.failed }

func (s *Store) latchFailureLocked() {
	s.failedState = true
	s.failOnce.Do(func() { close(s.failed) })
}

// Snapshot returns a deep copy of the current verified store state.
func (s *Store) Snapshot() (StoreSnapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closedState || s.failedState {
		return StoreSnapshot{}, ErrStoreInvalid
	}
	return StoreSnapshot{
		InstallationID: s.snap.InstallationID,
		Revision:       s.snap.Revision,
		Data:           cloneStoreData(s.snap.Data),
	}, nil
}

// ErrUnchanged aborts Store.Update without writing to disk.
var ErrUnchanged = errors.New("broker store unchanged")

// Update atomically mutates and persists Broker state. When twoPhaseRevoking is
// true, Phase 1 writes marker="revoking" to installation.json before mutating
// state.json (ADR-0003 / ADR-0007). Any commit error latches terminal failure.
func (s *Store) Update(ctx context.Context, twoPhaseRevoking bool, fn func(*StoreData) error) (StoreSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return StoreSnapshot{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closedState || s.failedState {
		return StoreSnapshot{}, ErrStoreInvalid
	}
	candidate := cloneStoreData(s.snap.Data)
	if err := fn(&candidate); err != nil {
		if errors.Is(err, ErrUnchanged) {
			return StoreSnapshot{
				InstallationID: s.snap.InstallationID,
				Revision:       s.snap.Revision,
				Data:           cloneStoreData(s.snap.Data),
			}, nil
		}
		return StoreSnapshot{}, err
	}
	if !candidate.valid() {
		return StoreSnapshot{}, ErrStoreInvalid
	}
	next := brokerStateFile{
		Version:        brokerStoreVersion,
		InstallationID: s.snap.InstallationID,
		Revision:       s.snap.Revision + 1,
		Data:           candidate,
	}
	if err := s.commitLocked(next, false, twoPhaseRevoking); err != nil {
		s.latchFailureLocked()
		return StoreSnapshot{}, ErrStoreInvalid
	}
	return StoreSnapshot{
		InstallationID: s.snap.InstallationID,
		Revision:       s.snap.Revision,
		Data:           cloneStoreData(s.snap.Data),
	}, nil
}

func (s *Store) commitLocked(sf brokerStateFile, initial, twoPhaseRevoking bool) error {
	stateRaw, err := jsonv2.Marshal(sf, jsonv2.Deterministic(true))
	if err != nil || len(stateRaw) > maxBrokerStateSize {
		return ErrStoreInvalid
	}
	if twoPhaseRevoking {
		var curInst brokerInstFile
		if err := jsonv2.Unmarshal(s.instBytes, &curInst, jsonv2.RejectUnknownMembers(true)); err != nil {
			return ErrStoreInvalid
		}
		curInst.Marker = "revoking"
		revRaw, err := jsonv2.Marshal(curInst, jsonv2.Deterministic(true))
		if err != nil || len(revRaw) > maxBrokerInstSize {
			return ErrStoreInvalid
		}
		if err := s.replaceFile(s.installation, revRaw, false, true); err != nil {
			return err
		}
	}
	if err := s.replaceFile(s.state, stateRaw, initial, twoPhaseRevoking); err != nil {
		return err
	}
	inst := brokerInstFile{
		Version:        brokerStoreVersion,
		InstallationID: sf.InstallationID,
		Revision:       sf.Revision,
		SHA256:         sha256.Sum256(stateRaw),
		Marker:         "clean",
	}
	instRaw, err := jsonv2.Marshal(inst, jsonv2.Deterministic(true))
	if err != nil || len(instRaw) > maxBrokerInstSize {
		return ErrStoreInvalid
	}
	if err := s.replaceFile(s.installation, instRaw, initial, true); err != nil {
		return err
	}
	s.snap = StoreSnapshot{
		InstallationID: sf.InstallationID,
		Revision:       sf.Revision,
		Data:           cloneStoreData(sf.Data),
	}
	s.instBytes = instRaw
	return nil
}

func (s *Store) replaceFile(d dirHandle, data []byte, initial, failClosed bool) error {
	if !d.protected() {
		return ErrStoreInvalid
	}
	tmp := d.temporary()
	f, err := d.root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return ErrStoreInvalid
	}
	created, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return ErrStoreInvalid
	}
	if _, err = f.Write(data); err == nil {
		err = s.syncFile(f)
	}
	staged, statErr := d.root.Lstat(tmp)
	if statErr != nil || !os.SameFile(created, staged) {
		_ = f.Close()
		return ErrStoreInvalid
	}
	if err != nil || !d.protected() || staged.Mode() != 0o600 || !ownedRegularOrDir(staged) {
		_ = f.Close()
		if failClosed {
			_ = s.syncFile(d.lock)
		} else {
			_ = d.root.Remove(tmp)
		}
		return ErrStoreInvalid
	}
	if f.Close() != nil {
		return ErrStoreInvalid
	}
	if initial {
		err = d.root.Link(tmp, d.name)
	} else {
		err = d.root.Rename(tmp, d.name)
	}
	if initial || (err != nil && !failClosed) {
		if d.root.Remove(tmp) != nil {
			return ErrStoreInvalid
		}
	}
	if err != nil {
		if failClosed {
			_ = s.syncFile(d.lock)
		}
		return ErrStoreInvalid
	}
	if s.syncFile(d.lock) != nil {
		return ErrStoreInvalid
	}
	return nil
}

// ReconcileConfig applies startup HA-identity and per-device mapping
// generation rules (ADR-0007 §3 & §4) before the mTLS listener opens.
// Removed devices retain their mapping_generation with Present=false.
func (s *Store) ReconcileConfig(ctx context.Context, c *Config, reg *device.Registry, now time.Time) (StoreSnapshot, error) {
	return s.Update(ctx, true, func(d *StoreData) error {
		changed := false
		// Prune any expired rotation keys on startup.
		nowUnix := now.Unix()
		for k, entry := range d.AllowedSPKIs {
			if entry.Expiry > 0 && nowUnix >= entry.Expiry {
				delete(d.AllowedSPKIs, k)
				changed = true
			}
		}

		haHash := ComputeHAIdentityHash(d.FPKey, c.HomeAssistant.URL, c.HomeAssistant.InstallationID)
		if haHash != d.LastHAIdentity {
			d.HAGeneration++
			d.LastHAIdentity = haHash
			d.Approvals = map[string]thermostat.Approval{}
			d.ConfirmedThermostats = map[string]storage.Digest{}
			changed = true
		}

		if d.Mappings == nil {
			d.Mappings = map[string]MappingRecord{}
		}
		if d.ConfirmedThermostats == nil {
			d.ConfirmedThermostats = map[string]storage.Digest{}
		}
		activeIDs := make(map[string]bool, len(reg.Devices()))
		for _, dev := range reg.Devices() {
			id := dev.ID()
			activeIDs[id] = true
			mHash := ComputeMappingHash(d.FPKey, dev)
			rec, exists := d.Mappings[id]
			switch {
			case !exists:
				d.Mappings[id] = MappingRecord{Generation: 1, LastHash: mHash, Present: true}
				delete(d.ConfirmedThermostats, id)
				changed = true
			case !rec.Present || rec.LastHash != mHash:
				rec.Generation++
				rec.LastHash = mHash
				rec.Present = true
				d.Mappings[id] = rec
				delete(d.ConfirmedThermostats, id)
				changed = true
			}
		}
		// Retain mapping_generation for removed devices while marking Present=false
		// and dropping any confirmed_thermostats entry for them.
		for id, rec := range d.Mappings {
			if !activeIDs[id] {
				if rec.Present {
					rec.Present = false
					d.Mappings[id] = rec
					changed = true
				}
				if _, ok := d.ConfirmedThermostats[id]; ok {
					delete(d.ConfirmedThermostats, id)
					changed = true
				}
				if _, ok := d.Approvals[id]; ok {
					delete(d.Approvals, id)
					changed = true
				}
			}
		}
		// Prune stale 24h write timestamps.
		cutoff := now.Add(-24 * time.Hour).Unix()
		for id, ts := range d.WriteWindows {
			kept := slices.DeleteFunc(slices.Clone(ts), func(v int64) bool { return v < cutoff })
			if len(kept) != len(ts) {
				if len(kept) == 0 {
					delete(d.WriteWindows, id)
				} else {
					d.WriteWindows[id] = kept
				}
				changed = true
			}
		}
		if !changed {
			return ErrUnchanged
		}
		return nil
	})
}

// OfflineRevokeClient removes target ("all" or 64-hex SPKI) from a stopped
// Broker's store using the two-phase revoking protocol.
func OfflineRevokeClient(c *Config, target string) (int, int, error) {
	s, err := OpenStore(c)
	if err != nil {
		return 0, 0, err
	}
	defer s.Close()
	if target != "all" {
		var dig storage.Digest
		if dig.UnmarshalText([]byte(target)) != nil || dig == (storage.Digest{}) {
			return 0, 0, errors.New("invalid SPKI digest")
		}
		target = hex.EncodeToString(dig[:])
	}
	removed := 0
	remaining := 0
	_, err = s.Update(context.Background(), true, func(d *StoreData) error {
		if target == "all" {
			removed = len(d.AllowedSPKIs)
			d.AllowedSPKIs = map[string]SPKIEntry{}
			remaining = 0
			if removed == 0 {
				return ErrUnchanged
			}
			return nil
		}
		if _, ok := d.AllowedSPKIs[target]; !ok {
			remaining = len(d.AllowedSPKIs)
			return ErrNotFound
		}
		delete(d.AllowedSPKIs, target)
		removed = 1
		remaining = len(d.AllowedSPKIs)
		return nil
	})
	return removed, remaining, err
}

// OfflineAdmitClient admits a client SPKI into a stopped Broker's store.
func OfflineAdmitClient(c *Config, spkiHex string, rotateTTL time.Duration, now time.Time) error {
	s, err := OpenStore(c)
	if err != nil {
		return err
	}
	defer s.Close()
	_, err = s.Update(context.Background(), false, func(d *StoreData) error {
		return applyAdmitMutation(d, spkiHex, rotateTTL, now)
	})
	return err
}

// ErrNotFound signals an explicit target SPKI or device was not present.
var ErrNotFound = errors.New("target not found")

// ErrConflict signals a conflicting rotation or concurrent revocation epoch mismatch.
var ErrConflict = errors.New("conflicting trust state")

const (
	defaultRotateTTL = 24 * time.Hour
	maxRotateTTL     = 72 * time.Hour
)

func applyAdmitMutation(d *StoreData, spkiHex string, rotateTTL time.Duration, now time.Time) error {
	var dig storage.Digest
	if dig.UnmarshalText([]byte(spkiHex)) != nil || dig == (storage.Digest{}) {
		return errors.New("invalid SPKI digest")
	}
	spkiHex = hex.EncodeToString(dig[:])
	if rotateTTL == 0 {
		rotateTTL = defaultRotateTTL
	}
	if rotateTTL < time.Second || rotateTTL > maxRotateTTL {
		return errors.New("rotate_ttl must be between 1s and 72h")
	}
	if d.AllowedSPKIs == nil {
		d.AllowedSPKIs = map[string]SPKIEntry{}
	}
	nowUnix := now.Unix()
	for k, e := range d.AllowedSPKIs {
		if e.Expiry > 0 && nowUnix >= e.Expiry {
			delete(d.AllowedSPKIs, k)
		}
	}
	// Idempotent re-admission of an already-permanent sole key.
	if existing, ok := d.AllowedSPKIs[spkiHex]; ok {
		if existing.Expiry == 0 {
			// Still enforce min() on any co-existing old key if rotating.
			for other, oe := range d.AllowedSPKIs {
				if other == spkiHex {
					continue
				}
				applyOldKeyExpiry(d.AllowedSPKIs, other, oe, nowUnix, rotateTTL)
			}
			return nil
		}
		// Never silently make an expiring old key permanent via admit-client.
		return ErrConflict
	}
	if len(d.AllowedSPKIs) >= maxAdmittedSPKIs {
		return ErrConflict
	}
	for oldKey, oe := range d.AllowedSPKIs {
		applyOldKeyExpiry(d.AllowedSPKIs, oldKey, oe, nowUnix, rotateTTL)
	}
	d.AllowedSPKIs[spkiHex] = SPKIEntry{Expiry: 0, RotationStarted: 0}
	return nil
}

func applyOldKeyExpiry(allowed map[string]SPKIEntry, key string, entry SPKIEntry, nowUnix int64, rotateTTL time.Duration) {
	cand := nowUnix + int64(rotateTTL/time.Second)
	if entry.RotationStarted == 0 {
		entry.RotationStarted = nowUnix
	}
	if entry.Expiry == 0 || cand < entry.Expiry {
		entry.Expiry = cand
	}
	allowed[key] = entry
}

func applyExtendMutation(d *StoreData, spkiHex string, ttl time.Duration, now time.Time) error {
	var dig storage.Digest
	if dig.UnmarshalText([]byte(spkiHex)) != nil || dig == (storage.Digest{}) {
		return errors.New("invalid SPKI digest")
	}
	spkiHex = hex.EncodeToString(dig[:])
	if ttl < time.Second || ttl > maxRotateTTL {
		return errors.New("ttl must be between 1s and 72h")
	}
	entry, ok := d.AllowedSPKIs[spkiHex]
	if !ok {
		return ErrNotFound
	}
	nowUnix := now.Unix()
	if entry.Expiry == 0 || nowUnix >= entry.Expiry || entry.RotationStarted == 0 {
		return ErrConflict
	}
	nextExp := nowUnix + int64(ttl/time.Second)
	hardCap := entry.RotationStarted + int64(maxRotateTTL/time.Second)
	if nextExp > hardCap {
		return ErrConflict
	}
	entry.Expiry = nextExp
	d.AllowedSPKIs[spkiHex] = entry
	return nil
}
