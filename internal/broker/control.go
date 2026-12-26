//go:build unix

package broker

import (
	"bytes"
	"context"
	"crypto/sha256"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/internal/brokerproto"
	"github.com/miron4dev/alisa-ha-adapter/internal/device"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/climate"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/thermostat"
	"github.com/miron4dev/alisa-ha-adapter/internal/homeassistant"
	"github.com/miron4dev/alisa-ha-adapter/internal/storage"
)

const (
	controlSocketName = "control.sock"
	defaultRuntimeDir = "/run/alisa-ha-broker"
	maxControlBody    = 64 << 10
)

var (
	errRuntimeDir = errors.New("broker runtime directory must be absolute, owned by this user and mode 0700")
	errControl    = errors.New("broker private control socket unavailable")
)

func runtimeDirPath() string {
	if d := os.Getenv("ALISA_HA_BROKER_RUNTIME_DIR"); d != "" {
		return filepath.Clean(d)
	}
	return defaultRuntimeDir
}

// ControlDir holds the locked os.Root handle for the Broker Unix control socket.
type ControlDir struct {
	dir  string
	root *os.Root
	lock *os.File
}

// LockControl opens and exclusively locks the 0700 runtime directory.
func LockControl() (*ControlDir, error) {
	d, err := openControlDir()
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(d.lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = d.Close()
		return nil, errControl
	}
	return d, nil
}

func openControlDir() (*ControlDir, error) {
	dir := runtimeDirPath()
	if !filepath.IsAbs(dir) {
		return nil, errRuntimeDir
	}
	info, err := os.Lstat(dir) //nolint:gosec // Operator runtime directory validated via fstat + mode 0700.
	if err != nil || !isPrivateDir(info) {
		return nil, errRuntimeDir
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, errRuntimeDir
	}
	f, err := root.Open(".")
	if err != nil {
		_ = root.Close()
		return nil, errRuntimeDir
	}
	d := &ControlDir{dir: dir, root: root, lock: f}
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) || !isPrivateDir(opened) {
		_ = d.Close()
		return nil, errRuntimeDir
	}
	return d, nil
}

func (d *ControlDir) valid() bool {
	info, err := os.Lstat(d.dir)
	if err != nil || !isPrivateDir(info) {
		return false
	}
	opened, err := d.lock.Stat()
	return err == nil && os.SameFile(info, opened) && isPrivateDir(opened)
}

func (d *ControlDir) socket() os.FileInfo {
	info, err := d.root.Lstat(controlSocketName)
	if err != nil || info.Mode() != os.ModeSocket|0600 {
		return nil
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Geteuid() {
		return nil
	}
	return info
}

func isPrivateDir(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && info.Mode() == os.ModeDir|0o700 && int(st.Uid) == os.Geteuid()
}

// Close releases the runtime directory lock and os.Root.
func (d *ControlDir) Close() error {
	var err error
	if d.lock != nil {
		err = d.lock.Close()
	}
	if d.root != nil {
		err = errors.Join(err, d.root.Close())
	}
	return err
}

// Listen binds control.sock inside the anchored os.Root with SetUnlinkOnClose(false).
func (d *ControlDir) Listen(ctx context.Context) (net.Listener, error) {
	if !d.valid() {
		return nil, errRuntimeDir
	}
	if info, err := d.root.Lstat(controlSocketName); err == nil {
		if info.Mode()&os.ModeSocket == 0 || d.root.Remove(controlSocketName) != nil {
			return nil, errControl
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, errControl
	}
	if !d.valid() {
		return nil, errRuntimeDir
	}
	sockPath := filepath.Join(d.dir, controlSocketName)
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "unix", sockPath)
	if err != nil {
		return nil, errControl
	}
	uln, ok := ln.(*net.UnixListener)
	if !ok {
		_ = ln.Close()
		return nil, errControl
	}
	uln.SetUnlinkOnClose(false)
	info, err := d.root.Lstat(controlSocketName)
	if err != nil || info.Mode()&os.ModeSocket == 0 || !d.valid() || d.root.Chmod(controlSocketName, 0600) != nil || !d.valid() || !os.SameFile(info, d.socket()) {
		_ = uln.Close()
		return nil, errControl
	}
	return &anchoredUnixListener{UnixListener: uln, root: d.root, info: info}, nil
}

type anchoredUnixListener struct {
	*net.UnixListener
	root *os.Root
	info os.FileInfo
	once sync.Once
}

func (l *anchoredUnixListener) Close() error {
	var err error
	l.once.Do(func() {
		err = l.UnixListener.Close()
		if info, e := l.root.Lstat(controlSocketName); e == nil && os.SameFile(info, l.info) {
			_ = l.root.Remove(controlSocketName)
		}
	})
	return err
}

// HealthReport is returned by Broker's private Unix GET /healthz.
type HealthReport struct {
	Live                  bool           `json:"live"`
	Ready                 bool           `json:"ready"`
	TLSReloadFailed       bool           `json:"tls_reload_failed,omitempty"`
	ClientCAReloadFailed  bool           `json:"client_ca_reload_failed,omitempty"`
	HAConnected           bool           `json:"ha_connected"`
	HACredential          string         `json:"ha_credential"`
	SnapshotReady         bool           `json:"snapshot_ready"`
	Fault                 string         `json:"fault,omitempty"`
	InstallationFP        storage.Digest `json:"installation_fp"`
	AdmittedClients       int            `json:"admitted_clients"`
	ConfirmedThermostats  int            `json:"confirmed_thermostats"`
	DroppedAuditEntries   uint64         `json:"dropped_audit_entries"`
	DroppedLogEntries     uint64         `json:"dropped_log_entries"`
	OperatorWriteFailures uint64         `json:"operator_write_failures"`
	AuditWriteFailures    uint64         `json:"audit_write_failures"`
	Sources               []SourceStatus `json:"sources,omitempty"`
}

// SourceStatus reports per-source HA diagnostics strictly on Broker /healthz (never on /v1/stream).
type SourceStatus struct {
	Device    string          `json:"device"`
	Property  device.Property `json:"property"`
	Role      string          `json:"role"`
	Entity    string          `json:"entity"`
	Attribute string          `json:"attribute,omitempty"`
	Selected  bool            `json:"selected"`
	Fault     string          `json:"fault,omitempty"`
}

// ConfirmLimitEntry describes one thermostat for operator GET /confirm-limits review.
type ConfirmLimitEntry struct {
	DeviceID         string                 `json:"device_id"`
	Entity           string                 `json:"entity"`
	MappingFP        storage.Digest         `json:"mapping_fp"`
	ConfiguredLimits brokerproto.WireLimits `json:"configured_limits"`
	EffectiveRange   *brokerproto.WireRange `json:"effective_range,omitempty"`
	Online           bool                   `json:"online"`
	Confirmed        bool                   `json:"confirmed"`
}

// ConfirmLimitsView is returned by GET /confirm-limits.
type ConfirmLimitsView struct {
	InstallationFP storage.Digest      `json:"installation_fp"`
	LimitsDigest   storage.Digest      `json:"limits_digest"`
	Devices        []ConfirmLimitEntry `json:"devices"`
}

// ConfirmLimitsRequest is accepted by POST /confirm-limits.
type ConfirmLimitsRequest struct {
	LimitsDigest storage.Digest `json:"limits_digest"`
	Devices      []string       `json:"devices"`
}

// AdmitClientRequest is accepted by POST /admit-client.
type AdmitClientRequest struct {
	SPKI             string `json:"spki"`
	RotateTTLSeconds int64  `json:"rotate_ttl_seconds,omitempty"`
}

// ExtendRotationRequest is accepted by POST /extend-rotation.
type ExtendRotationRequest struct {
	SPKI       string `json:"spki"`
	TTLSeconds int64  `json:"ttl_seconds"`
}

// RevokeClientRequest is accepted by POST /revoke-client.
type RevokeClientRequest struct {
	Target string `json:"target"`
}

// Health builds the current Broker HealthReport.
func (b *Broker) Health() HealthReport {
	conn, cred := b.ha.StreamStatus()
	snap := b.latestSnap.Load()
	b.haUnitMu.Lock()
	fault := b.haFault
	unit := b.haUnit
	b.haUnitMu.Unlock()
	if f := b.FatalReason(); f != "" {
		fault = f
	}
	tsnap := b.trust.Snapshot()
	conf := b.confirmed.Load()
	confCount := 0
	if conf != nil {
		confCount = len(*conf)
	}
	haSnap, _ := b.ha.LiveSnapshot()
	var sources []SourceStatus
	if live := haSnap.Climate(unit); live != nil && fault != "unit_pending" {
		sources = b.buildSources(live)
	}
	ready := b.FatalReason() == "" && snap != nil && snap.Ready
	return HealthReport{
		Live:            b.FatalReason() == "",
		Ready:           ready,
		HAConnected:     conn,
		TLSReloadFailed: b.tlsReloadFailed.Load(), ClientCAReloadFailed: b.caReloadFailed.Load(),
		HACredential:          cred,
		SnapshotReady:         snap != nil && snap.Generation != 0,
		Fault:                 fault,
		InstallationFP:        b.installationFP,
		AdmittedClients:       len(tsnap.Allowed),
		ConfirmedThermostats:  confCount,
		DroppedAuditEntries:   b.audit.DroppedAuditEntries(),
		DroppedLogEntries:     b.audit.DroppedLogEntries(),
		OperatorWriteFailures: b.audit.opQueue.writeFailures.Load(),
		AuditWriteFailures:    b.audit.auditQueue.writeFailures.Load(),
		Sources:               sources,
	}
}

func (b *Broker) buildSources(s *climate.Snapshot) []SourceStatus {
	var out []SourceStatus
	for _, d := range b.reg.Devices() {
		switch d.Type() {
		case device.Thermostat:
			entity, limits, _ := d.Thermostat()
			fault := "missing_entity"
			if e, present := s.Entities[entity]; present {
				view := thermostat.Snapshot{Current: true, State: e.State, Attributes: e.Attributes, Unit: s.TemperatureUnit}
				_, err := thermostat.Evaluate(limits, b.currentApproval(d.ID()), view)
				if err == nil {
					switch e.State {
					case "off":
					case "heat", "cool":
						if _, ok := view.CanonicalTarget(); !ok {
							err = thermostat.ErrUnconfirmed
						}
					default:
						err = thermostat.ErrMode
					}
				}
				fault = haFaultCode(err)
			}
			out = append(out, SourceStatus{Device: d.ID(), Property: device.Temperature, Role: "target", Entity: entity, Attribute: "temperature", Selected: fault == "", Fault: fault})
		case device.ClimateSensor:
			_, sels := climate.Map(d, s)
			for _, sel := range sels {
				for i, src := range sel.Sources {
					role := "primary"
					if i != 0 {
						role = "fallback"
					}
					out = append(out, SourceStatus{Device: d.ID(), Property: sel.Property, Role: role, Entity: src.Selector.Entity, Attribute: src.Selector.Attribute, Selected: sel.Winner == i, Fault: haFaultCode(src.Err)})
				}
			}
		}
	}
	return out
}

// ConfirmLimitsSnapshot computes the current operator review view and canonical
// limits_digest covering (installation_fp, ready thermostat entries).
// A thermostat is marked ready ONLY when HA is live with verified Celsius unit
// AND the entity currently evaluates to a valid effective range.
func (b *Broker) ConfirmLimitsSnapshot() (ConfirmLimitsView, map[string]thermostat.Approval) {
	haSnap, unit := b.ha.LiveSnapshot()
	var live *climate.Snapshot
	if unit == device.Temperature.Unit().HA {
		live = haSnap.Climate(unit)
	}
	entries := make([]ConfirmLimitEntry, 0)
	readyApprovals := make(map[string]thermostat.Approval)
	for _, d := range b.reg.Devices() {
		entity, limits, ok := d.Thermostat()
		if !ok {
			continue
		}
		entry := ConfirmLimitEntry{
			DeviceID:         d.ID(),
			Entity:           entity,
			MappingFP:        b.mappingFPs[d.ID()],
			ConfiguredLimits: brokerproto.WireLimits{Min: limits.Min, Max: limits.Max, Step: limits.Step},
			Confirmed:        b.isConfirmed(d.ID()),
		}
		if live != nil {
			if e, present := live.Entities[entity]; present {
				view := thermostat.Snapshot{Current: true, Unit: live.TemperatureUnit, State: e.State, Attributes: e.Attributes}
				if _, evalErr := thermostat.Evaluate(limits, b.currentApproval(d.ID()), view); evalErr == nil {
					if appr, hasAppr := b.ha.ThermostatApproval(d.ID()); hasAppr {
						entry.Online = true
						entry.EffectiveRange = &brokerproto.WireRange{
							Min:       appr.Range.Min,
							Max:       appr.Range.Max,
							Precision: appr.Range.Precision,
						}
						readyApprovals[d.ID()] = appr
					}
				}
			}
		}
		entries = append(entries, entry)
	}
	digest := computeLimitsDigest(b.installationFP, entries)
	return ConfirmLimitsView{
		InstallationFP: b.installationFP,
		LimitsDigest:   digest,
		Devices:        entries,
	}, readyApprovals
}

func computeLimitsDigest(installFP storage.Digest, entries []ConfirmLimitEntry) storage.Digest {
	type digestItem struct {
		DeviceID         string                 `json:"device_id"`
		Entity           string                 `json:"entity"`
		MappingFP        storage.Digest         `json:"mapping_fp"`
		ConfiguredLimits brokerproto.WireLimits `json:"configured_limits"`
		EffectiveRange   brokerproto.WireRange  `json:"effective_range"`
	}
	items := make([]digestItem, 0, len(entries))
	for _, e := range entries {
		if !e.Online || e.EffectiveRange == nil {
			continue
		}
		items = append(items, digestItem{
			DeviceID:         e.DeviceID,
			Entity:           e.Entity,
			MappingFP:        e.MappingFP,
			ConfiguredLimits: e.ConfiguredLimits,
			EffectiveRange:   *e.EffectiveRange,
		})
	}
	slices.SortFunc(items, func(a, b digestItem) int {
		if a.DeviceID < b.DeviceID {
			return -1
		}
		if a.DeviceID > b.DeviceID {
			return 1
		}
		return 0
	})
	payload := struct {
		InstallationFP storage.Digest `json:"installation_fp"`
		Items          []digestItem   `json:"items"`
	}{InstallationFP: installFP, Items: items}
	raw, _ := jsonv2.Marshal(payload, jsonv2.Deterministic(true))
	return sha256.Sum256(raw)
}

// ConfirmLimits validates limits_digest against current live ranges, persists
// confirmed approvals, and updates positive confirmed_thermostats ONLY for the
// ready thermostats included in that digest.
func (b *Broker) ConfirmLimits(ctx context.Context, req ConfirmLimitsRequest) (int, error) {
	b.trust.controlMu.Lock()
	defer b.trust.controlMu.Unlock()

	if err := ctx.Err(); err != nil {
		return 0, err
	}
	view, readyApprovals := b.ConfirmLimitsSnapshot()
	if len(readyApprovals) == 0 || req.LimitsDigest != view.LimitsDigest {
		return 0, ErrConflict
	}
	targetIDs := make([]string, 0, len(readyApprovals))
	if len(req.Devices) > 0 {
		for _, id := range req.Devices {
			if _, ok := readyApprovals[id]; !ok {
				return 0, ErrConflict
			}
			targetIDs = append(targetIDs, id)
		}
	} else {
		for id := range readyApprovals {
			targetIDs = append(targetIDs, id)
		}
	}
	slices.Sort(targetIDs)
	targetIDs = slices.Compact(targetIDs)

	var nextConfirmed map[string]storage.Digest
	err := b.updateApprovals(ctx, func(d *StoreData) error {
		current, live := b.ConfirmLimitsSnapshot()
		if current.LimitsDigest != req.LimitsDigest {
			return ErrConflict
		}
		if d.ConfirmedThermostats == nil {
			d.ConfirmedThermostats = map[string]storage.Digest{}
		}
		if d.Approvals == nil {
			d.Approvals = map[string]thermostat.Approval{}
		}
		for _, id := range targetIDs {
			d.ConfirmedThermostats[id] = b.mappingFPs[id]
			d.Approvals[id] = live[id]
		}
		nextConfirmed = maps.Clone(d.ConfirmedThermostats)
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrStoreInvalid) {
			b.triggerFatal("confirm_limits_store_failed")
		}
		return 0, err
	}
	b.confirmed.Store(&nextConfirmed)
	b.audit.Operator("confirm_limits", fmt.Sprintf("%d_devices", len(targetIDs)), 0, 0, 0, true)
	return len(targetIDs), nil
}

// NewControlServer builds the dedicated private Unix socket HTTP server so
// mTLS traffic can never starve operator containment.
func (b *Broker) NewControlServer() *http.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		h := b.Health()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if !h.Ready {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		raw, _ := jsonv2.Marshal(h)
		_, _ = w.Write(raw) //nolint:gosec // Sanitized local Unix socket health JSON.
	})
	mux.HandleFunc("GET /confirm-limits", func(w http.ResponseWriter, _ *http.Request) {
		view, _ := b.ConfirmLimitsSnapshot()
		writeControlJSON(w, http.StatusOK, view)
	})
	mux.HandleFunc("POST /confirm-limits", func(w http.ResponseWriter, r *http.Request) {
		var req ConfirmLimitsRequest
		if !decodeControlJSON(w, r, &req) {
			return
		}
		n, err := b.ConfirmLimits(r.Context(), req)
		if errors.Is(err, ErrConflict) {
			w.WriteHeader(http.StatusConflict)
			return
		}
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		writeControlJSON(w, http.StatusOK, map[string]any{"confirmed": n})
	})
	mux.HandleFunc("POST /admit-client", func(w http.ResponseWriter, r *http.Request) {
		var req AdmitClientRequest
		if !decodeControlJSON(w, r, &req) {
			return
		}
		ttl := time.Duration(req.RotateTTLSeconds) * time.Second
		err := b.trust.AdmitClient(r.Context(), req.SPKI, ttl)
		switch {
		case err == nil:
			w.WriteHeader(http.StatusNoContent)
		case errors.Is(err, ErrConflict):
			w.WriteHeader(http.StatusConflict)
		case errors.Is(err, ErrStoreInvalid):
			writeControlJSON(w, http.StatusInternalServerError, map[string]string{"action_required": "run_recover"})
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	})
	mux.HandleFunc("POST /extend-rotation", func(w http.ResponseWriter, r *http.Request) {
		var req ExtendRotationRequest
		if !decodeControlJSON(w, r, &req) {
			return
		}
		ttl := time.Duration(req.TTLSeconds) * time.Second
		err := b.trust.ExtendRotation(r.Context(), req.SPKI, ttl)
		switch {
		case err == nil:
			w.WriteHeader(http.StatusNoContent)
		case errors.Is(err, ErrNotFound):
			w.WriteHeader(http.StatusNotFound)
		case errors.Is(err, ErrConflict):
			w.WriteHeader(http.StatusConflict)
		case errors.Is(err, ErrStoreInvalid):
			writeControlJSON(w, http.StatusInternalServerError, map[string]string{"action_required": "run_recover"})
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	})
	mux.HandleFunc("POST /revoke-client", func(w http.ResponseWriter, r *http.Request) {
		var req RevokeClientRequest
		if !decodeControlJSON(w, r, &req) {
			return
		}
		res, err := b.trust.RevokeClient(r.Context(), req.Target, b.ha.DispatchBarrier)
		switch {
		case err == nil:
			writeControlJSON(w, http.StatusOK, res)
		case errors.Is(err, ErrNotFound):
			writeControlJSON(w, http.StatusNotFound, res)
		case errors.Is(err, ErrStoreInvalid):
			writeControlJSON(w, http.StatusInternalServerError, res)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	})
	return &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.RawQuery != "" || r.URL.ForceQuery {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mux.ServeHTTP(w, r)
		}),
		ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      10 * time.Second,
		MaxHeaderBytes:    4096,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
}

func decodeControlJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	data, err := io.ReadAll(io.LimitReader(r.Body, maxControlBody+1))
	if err != nil || len(data) > maxControlBody || len(data) == 0 {
		w.WriteHeader(http.StatusBadRequest)
		return false
	}
	if err := jsonv2.Unmarshal(data, dst, jsonv2.RejectUnknownMembers(true)); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return false
	}
	return true
}

func writeControlJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	raw, _ := jsonv2.Marshal(v)
	_, _ = w.Write(raw) //nolint:gosec // Local Unix socket control JSON with nosniff.
}

func dialBrokerControl(ctx context.Context, _, _ string) (net.Conn, error) {
	dir, err := openControlDir()
	if err != nil {
		return nil, err
	}
	defer func() { _ = dir.Close() }()
	sock := dir.socket()
	if sock == nil || !dir.valid() {
		return nil, errControl
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", filepath.Join(dir.dir, controlSocketName))
	if err != nil {
		return nil, errControl
	}
	if !dir.valid() || !os.SameFile(sock, dir.socket()) {
		_ = conn.Close()
		return nil, errControl
	}
	return conn, nil
}

func brokerControlDo(method, path string, body any) ([]byte, int, error) {
	var r io.Reader = http.NoBody
	if body != nil {
		raw, err := jsonv2.Marshal(body)
		if err != nil {
			return nil, 0, err
		}
		r = bytes.NewReader(raw)
	}
	tr := &http.Transport{
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 4096,
		DialContext:            dialBrokerControl,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, "http://localhost"+path, r)
	if err != nil {
		return nil, 0, errControl
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := tr.RoundTrip(req)
	if err != nil {
		if errors.Is(err, errRuntimeDir) {
			return nil, 0, errRuntimeDir
		}
		return nil, 0, errControl
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if err != nil || len(data) > 1<<20 {
		return nil, 0, errControl
	}
	return data, resp.StatusCode, nil
}

// ControlHealth queries Broker's private Unix /healthz and writes raw JSON to out.
func ControlHealth(out io.Writer) (bool, error) {
	data, status, err := brokerControlDo(http.MethodGet, "/healthz", nil)
	if err != nil {
		return false, err
	}
	var h HealthReport
	if err := jsonv2.Unmarshal(data, &h, jsonv2.RejectUnknownMembers(true)); err != nil {
		return false, errControl
	}
	_, _ = out.Write(data)
	_, _ = out.Write([]byte("\n"))
	return h.Live && h.Ready && status == http.StatusOK, nil
}

// ControlAdmitClient invokes POST /admit-client over the private Unix socket.
func ControlAdmitClient(spki string, rotateTTL time.Duration) error {
	_, status, err := brokerControlDo(http.MethodPost, "/admit-client", AdmitClientRequest{
		SPKI:             spki,
		RotateTTLSeconds: int64(rotateTTL / time.Second),
	})
	if err != nil {
		return err
	}
	switch status {
	case http.StatusNoContent:
		return nil
	case http.StatusInternalServerError:
		return ErrStoreInvalid
	case http.StatusConflict:
		return ErrConflict
	default:
		return fmt.Errorf("admit-client failed (status %d)", status)
	}
}

// ControlExtendRotation invokes POST /extend-rotation over the private Unix socket.
func ControlExtendRotation(spki string, ttl time.Duration) error {
	_, status, err := brokerControlDo(http.MethodPost, "/extend-rotation", ExtendRotationRequest{
		SPKI:       spki,
		TTLSeconds: int64(ttl / time.Second),
	})
	if err != nil {
		return err
	}
	switch status {
	case http.StatusNoContent:
		return nil
	case http.StatusNotFound:
		return ErrNotFound
	case http.StatusInternalServerError:
		return ErrStoreInvalid
	case http.StatusConflict:
		return ErrConflict
	default:
		return fmt.Errorf("extend-rotation failed (status %d)", status)
	}
}

// ControlRevokeClient invokes POST /revoke-client. Any EOF or non-200 response
// without persisted=true is treated identically to persisted=false (ADR-0007 §5.4.5).
func ControlRevokeClient(target string) (RevokeResult, int, error) {
	data, status, err := brokerControlDo(http.MethodPost, "/revoke-client", RevokeClientRequest{Target: target})
	if err != nil {
		return RevokeResult{Persisted: false, ActionRequired: "run_recover_and_revoke_ha_token"}, 1, err
	}
	var res RevokeResult
	if jsonv2.Unmarshal(data, &res, jsonv2.RejectUnknownMembers(true)) != nil {
		return RevokeResult{Persisted: false, ActionRequired: "run_recover_and_revoke_ha_token"}, 1, errControl
	}
	if status == http.StatusNotFound {
		return res, 1, ErrNotFound
	}
	if status != http.StatusOK || !res.Persisted {
		return res, 1, errors.New("revocation not persisted; run offline recover and revoke HA token")
	}
	if res.WritesAlreadyHandedOff > 0 {
		return res, 3, nil
	}
	return res, 0, nil
}

// ControlGetConfirmLimits fetches the operator review view for confirm-limits.
func ControlGetConfirmLimits() (ConfirmLimitsView, error) {
	data, status, err := brokerControlDo(http.MethodGet, "/confirm-limits", nil)
	if err != nil {
		return ConfirmLimitsView{}, err
	}
	if status != http.StatusOK {
		return ConfirmLimitsView{}, errControl
	}
	var view ConfirmLimitsView
	if err := jsonv2.Unmarshal(data, &view, jsonv2.RejectUnknownMembers(true)); err != nil {
		return ConfirmLimitsView{}, errControl
	}
	return view, nil
}

// ControlPostConfirmLimits submits a confirmed limits_digest to POST /confirm-limits.
func ControlPostConfirmLimits(req ConfirmLimitsRequest) (int, error) {
	data, status, err := brokerControlDo(http.MethodPost, "/confirm-limits", req)
	if err != nil {
		return 0, err
	}
	if status == http.StatusConflict {
		return 0, ErrConflict
	}
	if status != http.StatusOK {
		return 0, fmt.Errorf("confirm-limits failed (status %d)", status)
	}
	var resp struct {
		Confirmed int `json:"confirmed"`
	}
	if err := jsonv2.Unmarshal(data, &resp, jsonv2.RejectUnknownMembers(true)); err != nil {
		return 0, errControl
	}
	return resp.Confirmed, nil
}

// Serve runs the complete Broker process until ctx cancellation or terminal failure.
func Serve(ctx context.Context, cfgPath string, opLog, auditLog io.Writer) error {
	c, err := LoadConfig(cfgPath)
	if err != nil {
		return err
	}
	reg, err := device.Compile(c.Devices)
	if err != nil {
		return err
	}
	ha, err := homeassistant.New(c.HomeAssistant.HomeAssistant(), reg)
	if err != nil {
		return err
	}
	ctrlDir, err := LockControl()
	if err != nil {
		return err
	}
	defer func() { _ = ctrlDir.Close() }()

	store, err := OpenStore(c)
	if err != nil {
		return err
	}
	defer store.Close()

	snap, err := store.ReconcileConfig(ctx, c, reg, time.Now())
	if err != nil {
		return err
	}
	b, err := New(c, reg, ha, store, snap, Options{OperatorLog: opLog, AuditLog: auditLog})
	if err != nil {
		return err
	}

	ctrlLn, err := ctrlDir.Listen(ctx)
	if err != nil {
		b.audit.Close(context.WithoutCancel(ctx))
		return err
	}
	defer func() { _ = ctrlLn.Close() }()

	tcpLn, err := (&net.ListenConfig{}).Listen(ctx, "tcp", c.Listen)
	if err != nil {
		b.audit.Close(context.WithoutCancel(ctx))
		return errors.New("broker mTLS listener unavailable")
	}
	mtlsLn := b.WrapListener(tcpLn)

	return b.ServeListeners(ctx, mtlsLn, ctrlLn)
}

// ServeListeners runs the Broker with caller-supplied mTLS and control listeners.
func (b *Broker) ServeListeners(ctx context.Context, mtlsLn, ctrlLn net.Listener) error {
	httpSrv := b.NewHTTPServer()
	ctrlSrv := b.NewControlServer()

	workerCtx, stopWorkers := context.WithCancel(context.WithoutCancel(ctx))
	defer stopWorkers()

	workers := []func() error{
		func() error {
			err := httpSrv.Serve(mtlsLn)
			if errors.Is(err, http.ErrServerClosed) {
				return nil
			}
			return err
		},
		func() error {
			err := ctrlSrv.Serve(newLimitedListener(ctrlLn, 16, nil, nil))
			if errors.Is(err, http.ErrServerClosed) {
				return nil
			}
			return err
		},
		func() error {
			err := b.RunMonitor(workerCtx)
			if errors.Is(err, context.Canceled) {
				return nil
			}
			return err
		},
		func() error {
			b.RunMaintenance(workerCtx)
			return nil
		},
	}

	done := make(chan error, len(workers))
	for _, worker := range workers {
		go func() {
			done <- worker()
		}()
	}

	var fatalErr error
	remaining := len(workers)
	select {
	case <-ctx.Done():
	case <-b.fatalCh:
		fatalErr = errors.New("broker terminal failure: " + b.FatalReason())
	case <-b.store.Failed():
		b.triggerFatal("store_failed")
		fatalErr = errors.New("broker terminal failure: store_failed")
	case err := <-done:
		remaining--
		if err != nil {
			b.triggerFatal("worker_failed")
			fatalErr = err
		}
	}

	drainCtx, cancelDrain := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancelDrain()
	stopWorkers()
	_ = httpSrv.Shutdown(drainCtx)
	// Allow finishing /v1/actions handlers to flush their terminal action_result
	// frame (e.g. broker_storage_invalid) before severing hijacked sockets.
	actionsDone := make(chan struct{})
	go func() {
		b.actionWG.Wait()
		close(actionsDone)
	}()
	select {
	case <-actionsDone:
	case <-time.After(time.Second):
	}
	b.trust.CloseAllConnections()
	_ = ctrlSrv.Shutdown(drainCtx)
	for remaining > 0 {
		select {
		case err := <-done:
			remaining--
			if fatalErr == nil && err != nil {
				fatalErr = err
			}
		case <-drainCtx.Done():
			remaining = 0
		}
	}
	b.audit.Close(drainCtx)
	return fatalErr
}
