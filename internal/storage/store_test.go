package storage

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/miron4dev/alisa-ha-adapter/internal/config"
	"github.com/miron4dev/alisa-ha-adapter/internal/device"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/thermostat"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func dirs(t *testing.T) *config.Config {
	t.Helper()
	c := &config.Config{StateDir: t.TempDir(), InstallationDir: t.TempDir()}
	for _, path := range []string{c.StateDir, c.InstallationDir} {
		must(t, os.Chmod(path, 0700))
	}
	return c
}

func openStore(t *testing.T, c *config.Config) *Store {
	t.Helper()
	s, err := Open(c)
	must(t, err)
	t.Cleanup(func() { s.Close() })
	return s
}

func read(t *testing.T, s *Store) Snapshot {
	t.Helper()
	v, err := s.Read()
	must(t, err)
	return v
}

func pair(t *testing.T, c *config.Config) [2]string {
	t.Helper()
	var result [2]string
	for i, path := range []string{filepath.Join(c.StateDir, "state.json"), filepath.Join(c.InstallationDir, "installation.json")} {
		data, err := os.ReadFile(path)
		must(t, err)
		result[i] = string(data)
		info, err := os.Lstat(path)
		must(t, err)
		if info.Mode() != 0600 {
			t.Fatal("unprotected store file")
		}
	}
	return result
}

func TestInitAndUpdate(t *testing.T) {
	c := dirs(t)
	must(t, Init(c))
	old := pair(t, c)
	if Init(c) == nil || pair(t, c) != old {
		t.Fatal("repeat init overwrote pair")
	}
	s := openStore(t, c)
	old = pair(t, c)
	initial := read(t, s)
	if initial.Version != 1 || initial.Revision != 1 || initial.InstallationID == (Digest{}) || initial.Data.Grant != nil {
		t.Fatal("invalid initial state")
	}
	other := dirs(t)
	must(t, Init(other))
	if read(t, openStore(t, other)).InstallationID == initial.InstallationID {
		t.Fatal("reused identity")
	}
	stop := errors.New("abort")
	if err := s.Update(func(d *Data) error { d.Grant = &Grant{}; return stop }); err != stop || pair(t, c) != old {
		t.Fatal("partial transaction")
	}
	var retained *Data
	must(t, s.Update(func(d *Data) error {
		retained = d
		d.Approvals = map[string]thermostat.Approval{"heater": {Limits: device.Limits{Min: "12", Max: "25"}, Range: device.Range{Min: "16", Max: "22", Precision: "0.5"}}}
		return nil
	}))
	after := pair(t, c)
	var r record
	must(t, json.Unmarshal([]byte(after[1]), &r))
	if r.Version != 1 || r.Marker != "running" || r.InstallationID != initial.InstallationID || r.Revision != 2 || r.Digest != sha256.Sum256([]byte(after[0])) {
		t.Fatal("incorrect installation record")
	}
	saved := read(t, s)
	if !reflect.DeepEqual(saved.Data, *retained) || saved.Revision != 2 {
		t.Fatal("lost update")
	}
	clear(retained.Approvals)
	clear(saved.Data.Approvals)
	must(t, s.Shutdown(t.Context()))
	if _, err := s.Read(); err == nil {
		t.Fatal("read after close")
	}
	if got := read(t, openStore(t, c)); len(got.Data.Approvals) != 1 || got.Revision != 2 {
		t.Fatal("restart lost approval")
	}
}

func TestInitRefusesUnsafeDirectories(t *testing.T) {
	for _, tc := range []string{"same", "nested", "alias", "nonempty state", "nonempty installation", "public", "read only"} {
		t.Run(tc, func(t *testing.T) {
			c := dirs(t)
			original := *c
			switch tc {
			case "same":
				c.InstallationDir = c.StateDir
			case "nested":
				c.InstallationDir = filepath.Join(c.StateDir, "nested")
				must(t, os.Mkdir(c.InstallationDir, 0700))
			case "alias":
				c.InstallationDir = filepath.Join(t.TempDir(), "alias")
				must(t, os.Symlink(original.InstallationDir, c.InstallationDir))
			case "public":
				must(t, os.Chmod(c.StateDir, 0750))
			case "read only":
				must(t, os.Chmod(c.InstallationDir, 0500))
				defer os.Chmod(c.InstallationDir, 0700)
			default:
				dir := c.StateDir
				if tc == "nonempty installation" {
					dir = c.InstallationDir
				}
				must(t, os.WriteFile(filepath.Join(dir, ".existing"), []byte("keep"), 0600))
			}
			if err := Init(c); err == nil {
				t.Fatal("unsafe init")
			}
			for _, dir := range []string{original.StateDir, original.InstallationDir} {
				entries, err := os.ReadDir(dir)
				must(t, err)
				for _, e := range entries {
					if e.Name() != ".existing" && e.Name() != "nested" {
						t.Fatal("rejected init left files")
					}
				}
			}
		})
	}
}

func TestConcurrentTransactions(t *testing.T) {
	c := dirs(t)
	must(t, Init(c))
	s := openStore(t, c)
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			if err := s.Update(func(d *Data) error { return nil }); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if read(t, s).Revision != 13 {
		t.Fatal("lost revision")
	}
}

func TestProcessLocks(t *testing.T) {
	if state := os.Getenv("TEST_MIR35_STATE"); state != "" {
		c := &config.Config{StateDir: state, InstallationDir: os.Getenv("TEST_MIR35_RECORD")}
		if _, err := Open(c); !errors.Is(err, ErrBusy) {
			t.Fatal("competing process acquired store", err)
		}
		other := dirs(t)
		for _, cfg := range []*config.Config{{StateDir: c.StateDir, InstallationDir: other.InstallationDir}, {StateDir: other.StateDir, InstallationDir: c.InstallationDir}} {
			if err := Init(cfg); !errors.Is(err, ErrBusy) {
				t.Fatal("missing directory lock", err)
			}
		}
		return
	}
	c := dirs(t)
	must(t, Init(c))
	s := openStore(t, c)
	must(t, s.Update(func(*Data) error { return nil }))
	before := pair(t, c)
	cmd := exec.Command(os.Args[0], "-test.run=^TestProcessLocks$")
	cmd.Env = append(os.Environ(), "TEST_MIR35_STATE="+c.StateDir, "TEST_MIR35_RECORD="+c.InstallationDir)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if before != pair(t, c) {
		t.Fatal("competing writer changed store")
	}
	must(t, s.Shutdown(t.Context()))
	openStore(t, c)
}

func TestCommitFailure(t *testing.T) {
	for failAt := 1; failAt <= 4; failAt++ {
		c := dirs(t)
		must(t, Init(c))
		s := openStore(t, c)
		before := pair(t, c)
		var calls []bool
		s.syncFile = func(f *os.File) error {
			info, err := f.Stat()
			must(t, err)
			calls = append(calls, info.IsDir())
			if len(calls) == failAt {
				return errors.New("flush failure")
			}
			return f.Sync()
		}
		if s.Update(func(*Data) error { return nil }) == nil {
			t.Fatal("acknowledged failed flush")
		}
		if !slices.Equal(calls, []bool{false, true, false, true}[:failAt]) {
			t.Fatal("wrong flush order", calls)
		}
		select {
		case <-s.Failed():
		default:
			t.Fatal("missing terminal signal")
		}
		after := pair(t, c)
		if (after[0] != before[0]) != (failAt >= 2) || (after[1] != before[1]) != (failAt == 4) {
			t.Fatalf("incorrect replacement at flush %d", failAt)
		}
		if _, err := s.Read(); err == nil {
			t.Fatal("served failed store")
		}
		if s.Update(func(*Data) error { t.Fatal("ran callback after failure"); return nil }) == nil {
			t.Fatal("retried commit")
		}
		s.Close()
		for range 2 {
			if _, err := Open(c); err == nil || pair(t, c) != after {
				t.Fatal("accepted or modified interrupted pair")
			}
		}
	}
}

func linked() Data {
	return Data{
		Grant: &Grant{
			Binding: Digest{1}, Generation: Digest{2}, Access: Digest{3}, Refresh: Digest{4}, ConsumedCode: Digest{5},
			AccessExpires: 123, RefreshExpires: 456,
		},
		Requests: []Request{{
			ID: Digest{6}, Payload: Digest{7}, Mapping: Digest{8}, Expires: 123,
			Results: map[string]Outcome{"heater": "DEVICE_BUSY", "hall": "DEVICE_OFF"},
		}},
		Notifications: Notifications{
			Descriptor: Digest{9},
			Queue: []Notification{{
				Time: 10, Device: "heater",
				MappedProjection: MappedProjection{Mapping: strings.Repeat("a", 64), Projection: Projection{Online: true}},
			}},
		},
	}
}

func TestBoundedSections(t *testing.T) {
	c := dirs(t)
	must(t, Init(c))
	s := openStore(t, c)
	want := linked()
	for i := range 4096 {
		want.Grant.Spent = append(want.Grant.Spent, sha256.Sum256([]byte{byte(i), byte(i >> 8)}))
	}
	must(t, s.Update(func(d *Data) error { *d = want; return nil }))
	if !reflect.DeepEqual(read(t, s).Data, want) {
		t.Fatal("lost linked data")
	}
	before := pair(t, c)
	for _, change := range []func(d *Data){
		func(d *Data) { d.Grant.Spent = append(d.Grant.Spent, Digest{10}) },
		func(d *Data) { d.Grant.Access = Digest{} },
		func(d *Data) { d.Requests = slices.Repeat(d.Requests, 1025) },
		func(d *Data) { d.Notifications.Queue = slices.Repeat(d.Notifications.Queue, 1025) },
		func(d *Data) { d.Approvals = map[string]thermostat.Approval{"bad": {}} },
	} {
		if err := s.Update(func(d *Data) error { change(d); return nil }); !errors.Is(err, ErrData) || before != pair(t, c) {
			t.Fatal("invalid update", err)
		}
	}
	must(t, s.Update(func(d *Data) error { *d = Data{}; return nil }))
	if !reflect.DeepEqual(read(t, s).Data, Data{}) {
		t.Fatal("incomplete cleanup")
	}
}

// Normal data commits must never reset a running marker.
func TestCommitPreservesRunning(t *testing.T) {
	c := dirs(t)
	must(t, Init(c))
	s := openStore(t, c)
	must(t, s.Update(func(*Data) error { return nil }))
	s.Close()
	var r record
	must(t, json.Unmarshal([]byte(pair(t, c)[1]), &r))
	if r.Marker != "running" || r.Revision != 2 {
		t.Fatal("commit changed lifecycle marker")
	}
	if _, err := Open(c); !errors.Is(err, ErrInvalid) {
		t.Fatal("reopened running store")
	}
}

func TestSectionBudgets(t *testing.T) {
	d := linked()
	d.Requests = slices.Repeat(d.Requests, 1024)
	d.Notifications.Queue = slices.Repeat(d.Notifications.Queue, 1024)
	for i := range d.Requests {
		d.Requests[i].ID = sha256.Sum256([]byte{byte(i), byte(i >> 8)})
	}
	if !d.valid() {
		t.Fatal("rejected count limit")
	}
	long := strings.Repeat("x", 4500)
	for i := range d.Notifications.Queue {
		d.Notifications.Queue[i].Device = long
	}
	if d.valid() {
		t.Fatal("accepted queue over 4 MiB")
	}
	d.Notifications.Queue = nil
	for i := range d.Requests {
		d.Requests[i].Results = map[string]Outcome{long: "DONE", long + "y": "DONE"}
	}
	if d.valid() {
		t.Fatal("accepted requests over 8 MiB")
	}
}

func TestDataValidationInvariants(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Data)
	}{
		{"access expires zero", func(d *Data) { d.Grant.AccessExpires = 0 }},
		{"refresh expires zero", func(d *Data) { d.Grant.RefreshExpires = -1 }},
		{"spent zero digest", func(d *Data) { d.Grant.Spent = []Digest{{}} }},
		{"spent equals refresh", func(d *Data) { d.Grant.Spent = []Digest{d.Grant.Refresh} }},
		{"spent duplicate", func(d *Data) { d.Grant.Spent = []Digest{{9}, {9}} }},
		{"duplicate request id", func(d *Data) { d.Requests = append(d.Requests, d.Requests[0]) }},
		{"request expires zero", func(d *Data) { d.Requests[0].Expires = 0 }},
		{"invalid outcome", func(d *Data) { d.Requests[0].Results["heater"] = "UNKNOWN_CODE" }},
		{"invalid request device id", func(d *Data) { d.Requests[0].Results["bad id"] = "DONE" }},
		{"queue zero time", func(d *Data) { d.Notifications.Queue[0].Time = 0 }},
		{"queue uppercase mapping", func(d *Data) { d.Notifications.Queue[0].Mapping = strings.Repeat("A", 64) }},
		{"accepted invalid device", func(d *Data) {
			d.Notifications.Accepted = map[string]MappedProjection{"bad/id": {Mapping: strings.Repeat("a", 64)}}
		}},
		{"accepted invalid fingerprint", func(d *Data) {
			d.Notifications.Accepted = map[string]MappedProjection{"heater": {Mapping: "not-hex"}}
		}},
		{"unlinked with requests", func(d *Data) {
			*d = Data{Requests: d.Requests}
		}},
		{"unlinked with queue", func(d *Data) {
			*d = Data{Notifications: Notifications{Queue: d.Notifications.Queue}}
		}},
		{"unlinked with accepted", func(d *Data) {
			*d = Data{Notifications: Notifications{Accepted: map[string]MappedProjection{"heater": {Mapping: strings.Repeat("a", 64)}}}}
		}},
		{"unlinked with descriptor", func(d *Data) {
			*d = Data{Notifications: Notifications{Descriptor: Digest{1}}}
		}},
		{"unlinked with lost", func(d *Data) {
			*d = Data{Notifications: Notifications{Lost: 1}}
		}},
		{"approval invalid id", func(d *Data) {
			d.Approvals = map[string]thermostat.Approval{
				"bad/id": {Limits: device.Limits{Min: "16", Max: "24"}, Range: device.Range{Min: "16", Max: "24", Precision: "1"}},
			}
		}},
		{"too many approvals", func(d *Data) {
			d.Approvals = make(map[string]thermostat.Approval, device.MaxDevices+1)
			a := thermostat.Approval{Limits: device.Limits{Min: "16", Max: "24"}, Range: device.Range{Min: "16", Max: "24", Precision: "1"}}
			for i := range device.MaxDevices + 1 {
				d.Approvals[fmt.Sprintf("dev-%d", i)] = a
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := linked()
			tc.mutate(&d)
			if d.valid() {
				t.Fatalf("accepted invalid data for %s", tc.name)
			}
		})
	}
}
