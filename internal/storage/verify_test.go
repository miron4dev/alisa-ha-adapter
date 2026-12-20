package storage

import (
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func encode(t *testing.T, value any) string {
	t.Helper()
	data, err := marshalJSON(value)
	must(t, err)
	return string(data)
}

func TestRejectedPairUntouched(t *testing.T) {
	for _, tc := range []string{"state version", "record version", "id", "revision", "digest", "revoking", "running", "unknown marker", "malformed", "unknown key", "duplicate", "trailing", "short digest", "uppercase digest", "invalid data", "oversized record", "old state", "legacy notification", "legacy accepted reading"} {
		t.Run(tc, func(t *testing.T) {
			c := dirs(t)
			must(t, Init(c))
			first := pair(t, c)
			s := openStore(t, c)
			must(t, s.Update(t.Context(), func(d *Data) error { *d = linked(); return nil }))
			snapshot := read(t, s)
			must(t, s.Shutdown(t.Context()))
			r := s.current
			switch tc {
			case "state version":
				snapshot.Version++
			case "record version":
				r.Version++
			case "id":
				snapshot.InstallationID[0] ^= 1
			case "revision":
				r.Revision--
			case "revoking":
				r.Marker = markerRevoking
			case "running":
				r.Marker = "running"
			case "unknown marker":
				r.Marker = ""
			case "invalid data":
				snapshot.Data.Grant = nil
			}
			state := encode(t, snapshot)
			switch tc {
			case "unknown key":
				state = `{"private-marker":true,` + state[1:]
			case "duplicate":
				state = `{"version":1,` + state[1:]
			case "trailing":
				state += "{}"
			case "malformed":
				state = state[:len(state)-1]
			case "legacy notification":
				// Even a correctly paired older snapshot cannot establish the
				// source of an event that never recorded a fingerprint.
				mapping := snapshot.Data.Notifications.Queue[0].Mapping
				state = strings.Replace(state, `"mapping":"`+mapping+`",`, "", 1)
			case "legacy accepted reading":
				state = strings.Replace(state, `"queue":`, `"accepted":{"heater":{"online":true,"target":21.5}},"queue":`, 1)
			}
			r.Digest = sha256.Sum256([]byte(state))
			if tc == "digest" {
				r.Digest[0] ^= 1
			}
			if tc == "old state" {
				state = first[0]
			}
			rec := encode(t, r)
			if tc == "short digest" {
				rec = strings.Replace(rec, `"sha256":"`, `"sha256":"a`, 1)
			}
			if tc == "uppercase digest" {
				// Replace one lowercase hex char in sha256 with uppercase.
				prefix := `"sha256":"`
				idx := strings.Index(rec, prefix)
				if idx < 0 {
					t.Fatal("missing sha256 field")
				}
				rec = rec[:idx+len(prefix)] + strings.ToUpper(rec[idx+len(prefix):idx+len(prefix)+64]) + rec[idx+len(prefix)+64:]
				if !strings.ContainsAny(rec[idx+len(prefix):idx+len(prefix)+64], "ABCDEF") {
					rec = rec[:idx+len(prefix)] + "A" + rec[idx+len(prefix)+1:]
				}
			}
			if tc == "oversized record" {
				rec += strings.Repeat(" ", 1024)
			}
			must(t, os.WriteFile(filepath.Join(c.StateDir, "state.json"), []byte(state), 0o600))
			must(t, os.WriteFile(filepath.Join(c.InstallationDir, "installation.json"), []byte(rec), 0o600))
			for range 2 {
				if _, err := Open(c); !errors.Is(err, ErrInvalid) {
					t.Fatal("expected recovery diagnostic", err)
				}
				if pair(t, c) != [2]string{state, rec} {
					t.Fatal("modified rejected pair")
				}
			}
		})
	}
}

func TestFileProtection(t *testing.T) {
	for _, tc := range []string{"missing", "symlink", "hard link", "public", "read only", "unwritable directory", "oversized", "stale temporary"} {
		t.Run(tc, func(t *testing.T) {
			c := dirs(t)
			must(t, Init(c))
			path := filepath.Join(c.StateDir, "state.json")
			backup := filepath.Join(c.StateDir, "other")
			switch tc {
			case "missing":
				must(t, os.Remove(path))
			case "symlink":
				must(t, os.Rename(path, backup))
				must(t, os.Symlink("other", path))
			case "hard link":
				must(t, os.Link(path, backup))
			case "public":
				must(t, os.Chmod(path, 0o644))
			case "read only":
				must(t, os.Chmod(path, 0o400))
			case "unwritable directory":
				must(t, os.Chmod(c.InstallationDir, 0o500))
				defer func() { _ = os.Chmod(c.InstallationDir, 0o700) }()
			case "oversized":
				must(t, os.Truncate(path, maxStateBytes+1))
			case "stale temporary":
				must(t, os.WriteFile(filepath.Join(c.InstallationDir, ".installation.json.tmp"), []byte("existing"), 0o600))
			}
			before, statErr := os.Lstat(path)
			if _, err := Open(c); err == nil {
				t.Fatal("unsafe store accepted")
			}
			after, err := os.Lstat(path)
			if statErr != nil {
				if !errors.Is(err, os.ErrNotExist) {
					t.Fatal("missing file created")
				}
			} else if err != nil || !os.SameFile(before, after) || after.Mode() != before.Mode() || after.ModTime() != before.ModTime() {
				t.Fatal("file replaced or repaired")
			}
		})
	}
}

func TestVerifiedAccess(t *testing.T) {
	for _, tc := range []string{"matched rollback", "permission loss", "interrupted rename", "path replaced"} {
		t.Run(tc, func(t *testing.T) {
			c := dirs(t)
			must(t, Init(c))
			first := pair(t, c)
			s := openStore(t, c)
			must(t, s.Update(t.Context(), func(*Data) error { return nil }))
			before := pair(t, c)
			switch tc {
			case "matched rollback":
				must(t, os.WriteFile(filepath.Join(c.StateDir, "state.json"), []byte(first[0]), 0o600))
				must(t, os.WriteFile(filepath.Join(c.InstallationDir, "installation.json"), []byte(first[1]), 0o600))
				if _, err := s.Read(t.Context()); err == nil {
					t.Fatal("missed live rollback")
				}
			case "permission loss":
				must(t, os.Chmod(c.InstallationDir, 0o500))
				err := s.Update(t.Context(), func(*Data) error { t.Fatal("called on unusable store"); return nil })
				must(t, os.Chmod(c.InstallationDir, 0o700))
				if err == nil || pair(t, c) != before {
					t.Fatal("changed pair despite permission loss")
				}
			case "interrupted rename":
				s.syncFile = func(f *os.File) error {
					must(t, f.Sync())
					return os.Remove(filepath.Join(c.StateDir, ".state.json.tmp"))
				}
				if s.Update(t.Context(), func(*Data) error { return nil }) == nil || pair(t, c) != before {
					t.Fatal("ignored rename failure")
				}
			case "path replaced":
				backup := c.StateDir + ".old"
				must(t, os.Rename(c.StateDir, backup))
				defer func() { _ = os.Rename(backup, c.StateDir) }()
				must(t, os.Symlink(backup, c.StateDir))
				defer func() { _ = os.Remove(c.StateDir) }()
				if _, err := s.Read(t.Context()); err == nil {
					t.Fatal("missed directory swap")
				}
			}
			select {
			case <-s.Failed():
			default:
				t.Fatal("no failure signal")
			}
		})
	}
}

func TestReplacementRaces(t *testing.T) {
	for _, tc := range []string{"temp replaced", "directory permissions", "init destination appeared"} {
		t.Run(tc, func(t *testing.T) {
			c := dirs(t)
			path := filepath.Join(c.StateDir, "state.json")
			if tc == "init destination appeared" {
				s, err := acquire(c)
				must(t, err)
				defer s.Close()
				s.syncFile = func(f *os.File) error {
					must(t, f.Sync())
					return os.WriteFile(path, []byte("existing"), 0o600)
				}
				if s.replace(s.state, []byte("new"), true, false) == nil {
					t.Fatal("overwrote racing creator")
				}
				data, err := os.ReadFile(path)
				must(t, err)
				if string(data) != "existing" {
					t.Fatal("replaced existing destination")
				}
				return
			}
			must(t, Init(c))
			s := openStore(t, c)
			before := pair(t, c)
			tmp := filepath.Join(c.StateDir, ".state.json.tmp")
			s.syncFile = func(f *os.File) error {
				must(t, f.Sync())
				if tc == "directory permissions" {
					return os.Chmod(c.StateDir, 0o755)
				}
				must(t, os.Remove(tmp))
				return os.WriteFile(tmp, []byte("other"), 0o600)
			}
			if s.Update(t.Context(), func(*Data) error { return nil }) == nil || pair(t, c) != before {
				t.Fatal("published unprotected or substituted file")
			}
			if tc == "temp replaced" {
				data, err := os.ReadFile(tmp)
				must(t, err)
				if string(data) != "other" {
					t.Fatal("modified unrelated file")
				}
			}
		})
	}
}
