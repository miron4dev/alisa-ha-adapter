package storage

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"syscall"
	"testing"

	"github.com/miron4dev/alisa-ha-adapter/internal/config"
)

// Kill the test binary at an exact file or directory flush boundary without
// a timing race or a production failpoint. No deferred cleanup can run.
func crashAt(t *testing.T, phase string, at int, c *config.Config) {
	t.Helper()
	var (
		s   *Store
		err error
	)
	if phase == "recovery" {
		s, err = acquire(c)
	} else {
		s, err = Open(c)
	}
	must(t, err)
	kill := func() {
		must(t, syscall.Kill(os.Getpid(), syscall.SIGKILL))
		select {}
	}
	flush := 0
	s.syncFile = func(f *os.File) error {
		flush++
		if at == -flush {
			kill()
		}
		must(t, f.Sync())
		if at == flush {
			kill()
		}
		return nil
	}
	switch phase {
	case "service":
		must(t, s.Do(t.Context(), func(context.Context) error { kill(); return nil }))
	case "update":
		must(t, s.Update(t.Context(), func(d *Data) error {
			d.Notifications.Lost++
			return nil
		}))
	case "revoke":
		must(t, s.Revoke(t.Context(), Digest{2}))
	case "recovery":
		must(t, s.reset())
	}
	if at == 0 {
		kill()
	}
	t.Fatal("did not reach kill point")
}

func TestForcedTermination(t *testing.T) {
	if phase := os.Getenv("TEST_MIR36_PHASE"); phase != "" {
		at, err := strconv.Atoi(os.Getenv("TEST_MIR36_FLUSH"))
		must(t, err)
		crashAt(t, phase, at, &config.Config{
			StateDir: os.Getenv("TEST_MIR36_STATE"), InstallationDir: os.Getenv("TEST_MIR36_INSTALLATION"),
		})
		return
	}
	// Negative indices kill before the specified sync, positive ones
	// immediately after it returns. Zero kills after the commit completes.
	for _, tc := range []struct {
		phase   string
		flushes []int
	}{
		{"service", []int{1}},
		{"update", []int{1, 2, 3, 0}},
		{"revoke", []int{1, 2, 3, 4, 5, 0}},
		{"recovery", []int{1, 2, 3, 4, 0}},
	} {
		for _, at := range tc.flushes {
			t.Run(tc.phase+"/"+strconv.Itoa(at), func(t *testing.T) {
				c := dirs(t)
				must(t, Init(c))
				s := openStore(t, c)
				must(t, s.Update(t.Context(), func(d *Data) error { *d = linked(); return nil }))
				old := read(t, s)
				must(t, s.Shutdown(t.Context()))
				cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestForcedTermination$")
				cmd.Env = append(os.Environ(), "TEST_MIR36_PHASE="+tc.phase, "TEST_MIR36_FLUSH="+strconv.Itoa(at),
					"TEST_MIR36_STATE="+c.StateDir, "TEST_MIR36_INSTALLATION="+c.InstallationDir)
				output, err := cmd.CombinedOutput()
				var exit *exec.ExitError
				if !errors.As(err, &exit) || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
					t.Fatalf("expected forced termination, got %v %s", err, output)
				}
				if tc.phase == "service" {
					// Ordinary idle crash restarts cleanly from the last atomic commit.
					if !reflect.DeepEqual(read(t, openStore(t, c)), old) {
						t.Fatal("idle crash lost committed work")
					}
					return
				}
				if at == 0 {
					switch tc.phase {
					case "recovery":
						checkReset(t, c, old.InstallationID)
					case "revoke":
						if !reflect.DeepEqual(read(t, openStore(t, c)).Data, Data{}) {
							t.Fatal("completed revocation retained grant")
						}
					case "update":
						got := read(t, openStore(t, c))
						if got.Revision != old.Revision+1 || got.Data.Notifications.Lost != old.Data.Notifications.Lost+1 {
							t.Fatal("completed update lost committed revision")
						}
					}
					return
				}
				for range 2 {
					if _, err := Open(c); !errors.Is(err, ErrInvalid) {
						t.Fatalf("admitted interrupted %s at flush %d: %v", tc.phase, at, err)
					}
				}
				must(t, Recover(c))
				checkReset(t, c, old.InstallationID)
			})
		}
	}
}

func checkReset(t *testing.T, c *config.Config, old Digest) {
	t.Helper()
	s := openStore(t, c)
	got := read(t, s)
	if got.InstallationID == old || got.Revision != 1 || !reflect.DeepEqual(got.Data, Data{}) {
		t.Fatal("recovery retained previous installation or work")
	}
	must(t, s.Shutdown(t.Context()))
	next := openStore(t, c)
	if !reflect.DeepEqual(read(t, next), got) {
		t.Fatal("reset did not survive clean restart")
	}
	must(t, next.Shutdown(t.Context()))
}

func TestRestoredCopies(t *testing.T) {
	for _, change := range []string{"unlink", "rotation"} {
		t.Run(change, func(t *testing.T) {
			c := dirs(t)
			must(t, Init(c))
			s := openStore(t, c)
			must(t, s.Update(t.Context(), func(d *Data) error {
				*d = linked()
				d.Grant.Spent = []Digest{{11}}
				d.Requests[0].Pending = true
				d.Notifications.Accepted = map[string]MappedProjection{"heater": d.Notifications.Queue[0].MappedProjection}
				return nil
			}))
			old := read(t, s)
			must(t, s.Shutdown(t.Context()))
			backup := pair(t, c)
			s = openStore(t, c)
			if change == "unlink" {
				must(t, s.Revoke(t.Context(), old.Data.Grant.Generation))
			} else {
				must(t, s.Update(t.Context(), func(d *Data) error {
					d.Grant.Spent = append(d.Grant.Spent, d.Grant.Refresh)
					d.Grant.Access, d.Grant.Refresh = Digest{12}, Digest{13}
					return nil
				}))
			}
			must(t, s.Shutdown(t.Context()))
			isolated := dirs(t)
			state := filepath.Join(isolated.StateDir, "state.json")
			rec := filepath.Join(isolated.InstallationDir, "installation.json")
			must(t, os.WriteFile(state, []byte(backup[0]), 0o600))
			must(t, os.WriteFile(rec, []byte(pair(t, c)[1]), 0o600))
			for range 2 {
				if _, err := Open(isolated); !errors.Is(err, ErrInvalid) {
					t.Fatal("accepted state-only restore", err)
				}
			}
			// A matching full restore cannot be distinguished from a clean stop.
			// Recover offline without ever opening the restored pair for service.
			must(t, os.WriteFile(rec, []byte(backup[1]), 0o600))
			must(t, Recover(isolated))
			checkReset(t, isolated, old.InstallationID)
			freshStore := openStore(t, isolated)
			must(t, freshStore.Update(t.Context(), func(d *Data) error {
				d.Grant = &Grant{Binding: Digest{20}, Generation: Digest{21}, Access: Digest{22},
					Refresh: Digest{23}, ConsumedCode: Digest{24}, AccessExpires: 100, RefreshExpires: 200}
				return nil
			}))
			must(t, freshStore.Shutdown(t.Context()))
			if g := read(t, openStore(t, isolated)).Data.Grant; g == nil || g.reusesCredential(old.Data.Grant) {
				t.Fatal("fresh link missing or reused former credentials")
			}
		})
	}
}

func TestRecoveryReversedDirectories(t *testing.T) {
	c := dirs(t)
	must(t, Init(c))
	s := openStore(t, c)
	must(t, s.Update(t.Context(), func(d *Data) error { *d = linked(); return nil }))
	old := read(t, s)
	must(t, s.Shutdown(t.Context()))
	before := pair(t, c)
	swapped := *c
	swapped.StateDir, swapped.InstallationDir = c.InstallationDir, c.StateDir
	if Recover(&swapped) == nil {
		t.Fatal("reset reported success with reversed storage roles")
	}
	if pair(t, c) != before {
		t.Fatal("rejected reset changed original files")
	}
	for _, path := range []string{c.StateDir, c.InstallationDir} {
		entries, err := os.ReadDir(path)
		must(t, err)
		if len(entries) != 1 {
			t.Fatal("rejected reset wrote additional files")
		}
	}
	must(t, Recover(c))
	checkReset(t, c, old.InstallationID)
}

func TestConflictingStorageRoles(t *testing.T) {
	for _, name := range []string{"state.json", ".state.json.tmp", "installation.json", ".installation.json.tmp"} {
		t.Run(name, func(t *testing.T) {
			c := dirs(t)
			must(t, Init(c))
			before := pair(t, c)
			dir := c.StateDir
			if name == "state.json" || name == ".state.json.tmp" {
				dir = c.InstallationDir
			}
			// Even a dangling link at a reserved path must block recovery.
			path := filepath.Join(dir, name)
			must(t, os.Symlink("missing", path))
			if _, err := Open(c); err == nil {
				t.Fatal("mixed roles admitted for service")
			}
			if Recover(c) == nil || pair(t, c) != before {
				t.Fatal("reset ignored a conflicting record or staging file")
			}
			if target, err := os.Readlink(path); err != nil || target != "missing" {
				t.Fatal("conflicting entry changed")
			}
		})
	}
}
