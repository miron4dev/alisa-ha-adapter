package storage

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestCleanRestart(t *testing.T) {
	c := dirs(t)
	must(t, Init(c))
	initial := pair(t, c)
	s := openStore(t, c)
	if pair(t, c) != initial {
		t.Fatal("startup mutated clean storage pair")
	}
	must(t, s.Update(t.Context(), func(d *Data) error { *d = linked(); return nil }))
	want := read(t, s)
	offline := errors.New("HA offline")
	if !errors.Is(s.Do(t.Context(), func(context.Context) error { return offline }), offline) {
		t.Fatal("lost transport error")
	}
	must(t, s.Do(t.Context(), func(ctx context.Context) error { return ctx.Err() }))
	must(t, s.Shutdown(t.Context()))
	if err := s.Do(t.Context(), func(context.Context) error { t.Fatal("work after shutdown"); return nil }); err == nil {
		t.Fatal("admitted after shutdown")
	}
	restarted := openStore(t, c)
	if !reflect.DeepEqual(read(t, restarted), want) {
		t.Fatal("clean restart changed grant or pending work")
	}
	must(t, restarted.Revoke(t.Context(), Digest{99}))
	if !reflect.DeepEqual(read(t, restarted), want) {
		t.Fatal("obsolete revocation changed the current link")
	}
	must(t, restarted.Shutdown(t.Context()))
}

func TestDrainRevocation(t *testing.T) {
	c := dirs(t)
	must(t, Init(c))
	s := openStore(t, c)
	must(t, s.Update(t.Context(), func(d *Data) error { *d = linked(); return nil }))
	worker := make(chan error, 1)
	ready := make(chan struct{})
	go func() {
		worker <- s.Do(t.Context(), func(ctx context.Context) error {
			close(ready)
			<-ctx.Done()
			return ctx.Err()
		})
	}()
	<-ready
	writing, resume := make(chan struct{}), make(chan struct{})
	s.syncFile = func(f *os.File) error {
		if filepath.Base(f.Name()) == s.state.temporary() {
			close(writing)
			<-resume
		}
		return f.Sync()
	}
	revoked, stopped := make(chan error, 1), make(chan error, 1)
	go func() { revoked <- s.Revoke(t.Context(), Digest{2}) }()
	<-writing
	go func() { stopped <- s.Shutdown(t.Context()) }()
	if err := <-worker; !errors.Is(err, context.Canceled) {
		t.Fatal("worker was not cancelled")
	}
	if err := s.Update(t.Context(), func(*Data) error { t.Fatal("new writer"); return nil }); !errors.Is(err, errClosed) {
		t.Fatal("admission still open")
	}
	select {
	case <-stopped:
		t.Fatal("did not wait for revocation")
	default:
	}
	close(resume)
	must(t, <-revoked)
	must(t, <-stopped)
	if !reflect.DeepEqual(read(t, openStore(t, c)).Data, Data{}) {
		t.Fatal("revoked work survived shutdown")
	}
}

func TestDrainTimeout(t *testing.T) {
	c := dirs(t)
	must(t, Init(c))
	s := openStore(t, c)
	writing, resume := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- s.Update(t.Context(), func(*Data) error {
			close(writing)
			<-resume
			return nil
		})
	}()
	<-writing
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer cancel()
	if err := s.Shutdown(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("missed drain timeout", err)
	}
	s.Close()
	if err := Recover(c); !errors.Is(err, ErrBusy) {
		t.Fatal("released lock with live writer", err)
	}
	close(resume)
	if <-done == nil || s.Shutdown(t.Context()) == nil {
		t.Fatal("late writer or second shutdown succeeded")
	}
	// Once the aborted writer exits without mutating disk, locks release and
	// the last atomically committed clean pair remains valid.
	deadline := time.Now().Add(5 * time.Second)
	for {
		reopened, err := Open(c)
		if !errors.Is(err, ErrBusy) || time.Now().After(deadline) {
			must(t, err)
			reopened.Close()
			break
		}
		time.Sleep(time.Millisecond)
	}
}

// Abort is the terminal-failure stop. It drains like Shutdown but never
// writes, so the last committed pair stays valid for the next start.
func TestAbortLeavesStoreUntouched(t *testing.T) {
	c := dirs(t)
	must(t, Init(c))
	s := openStore(t, c)
	must(t, s.Update(t.Context(), func(d *Data) error { *d = linked(); return nil }))
	want := read(t, s)
	committed := pair(t, c)
	worker := make(chan error, 1)
	ready := make(chan struct{})
	go func() {
		worker <- s.Do(t.Context(), func(ctx context.Context) error {
			close(ready)
			<-ctx.Done()
			return ctx.Err()
		})
	}()
	<-ready
	if err := s.Abort(t.Context()); !errors.Is(err, errClosed) {
		t.Fatal("abort did not report the terminal failure", err)
	}
	if err := <-worker; !errors.Is(err, context.Canceled) {
		t.Fatal("worker was not cancelled", err)
	}
	select {
	case <-s.Failed():
	default:
		t.Fatal("abort did not latch terminal failure")
	}
	if err := s.Update(t.Context(), func(*Data) error { t.Fatal("new writer"); return nil }); err == nil {
		t.Fatal("admission still open")
	}
	if !errors.Is(s.Abort(t.Context()), errClosed) || !errors.Is(s.Shutdown(t.Context()), errClosed) {
		t.Fatal("stopped store finalized again")
	}
	if pair(t, c) != committed {
		t.Fatal("abort rewrote the store")
	}
	// Both locks are free and the last commit reopens unchanged.
	reopened := openStore(t, c)
	if !reflect.DeepEqual(read(t, reopened), want) {
		t.Fatal("aborted run lost committed data")
	}
}

func TestAbortTimeout(t *testing.T) {
	c := dirs(t)
	must(t, Init(c))
	s := openStore(t, c)
	committed := pair(t, c)
	writing, resume := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- s.Update(t.Context(), func(d *Data) error {
			close(writing)
			<-resume
			*d = linked()
			return nil
		})
	}()
	<-writing
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer cancel()
	if err := s.Abort(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("abort waited past its deadline", err)
	}
	if err := Recover(c); !errors.Is(err, ErrBusy) {
		t.Fatal("released lock with live writer", err)
	}
	close(resume)
	if err := <-done; !errors.Is(err, errClosed) {
		t.Fatal("late writer committed after abort", err)
	}
	if pair(t, c) != committed {
		t.Fatal("late writer changed the store")
	}
	// Once the late writer exits, locks release and the last commit reopens.
	deadline := time.Now().Add(5 * time.Second)
	for {
		reopened, err := Open(c)
		if !errors.Is(err, ErrBusy) || time.Now().After(deadline) {
			must(t, err)
			if !reflect.DeepEqual(read(t, reopened).Data, Data{}) {
				t.Fatal("late writer survived abort")
			}
			reopened.Close()
			break
		}
		time.Sleep(time.Millisecond)
	}
}

func TestUnsafeRevocation(t *testing.T) {
	for _, stage := range []string{"cancelled", "permissions", "between commits"} {
		t.Run(stage, func(t *testing.T) {
			c := dirs(t)
			must(t, Init(c))
			s := openStore(t, c)
			must(t, s.Update(t.Context(), func(d *Data) error { *d = linked(); return nil }))
			before := pair(t, c)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch stage {
			case "cancelled":
				cancel()
			case "permissions":
				must(t, os.Chmod(c.StateDir, 0o500))
				must(t, os.Chmod(c.InstallationDir, 0o500))
			case "between commits":
				// Let phase 1 ("revoking") succeed, then fail phase 2's
				// installation.json staging flush after state.json is replaced.
				instTmpFlushes := 0
				s.syncFile = func(f *os.File) error {
					if filepath.Base(f.Name()) == s.installation.temporary() {
						instTmpFlushes++
						if instTmpFlushes == 2 {
							return errors.New("flush failure")
						}
					}
					return f.Sync()
				}
			}
			err := s.Revoke(ctx, Digest{2})
			must(t, os.Chmod(c.StateDir, 0o700))
			must(t, os.Chmod(c.InstallationDir, 0o700))
			if err == nil || s.Revoke(t.Context(), Digest{2}) == nil {
				t.Fatal("unsafe run continued")
			}
			select {
			case <-s.Failed():
			default:
				t.Fatal("no failure signal")
			}
			select {
			case <-s.closed:
			default:
				t.Fatal("work channel not closed on failure")
			}
			if s.Shutdown(t.Context()) == nil {
				t.Fatal("clean shutdown after failed revoke")
			}
			after := pair(t, c)
			switch stage {
			case "cancelled", "between commits":
				if (after[0] != before[0]) != (stage == "between commits") {
					t.Fatal("unexpected state boundary")
				}
				var r record
				must(t, strictUnmarshal([]byte(after[1]), &r))
				if r.Marker != markerRevoking {
					t.Fatalf("expected revoking marker on disk, got %q", r.Marker)
				}
				for range 2 {
					if _, err := Open(c); !errors.Is(err, ErrInvalid) || pair(t, c) != after {
						t.Fatalf("restarted after failed revoke (%s): %v", stage, err)
					}
				}
			case "permissions":
				// Read-only directories prevented any write; the live store
				// latched terminal failure and refused further operations.
				if after != before {
					t.Fatal("modified read-only storage")
				}
			}
		})
	}
}

func TestLifecycleFlushFailure(t *testing.T) {
	for _, phase := range []string{"revoke", "replay", "replace", "unlink", "recovery"} {
		t.Run(phase, func(t *testing.T) {
			flushes := 6 // phase 1 (2 flushes) + phase 2 commit (4 flushes)
			if phase == "recovery" {
				flushes = 5 // recovery: discard dir sync + 4 commit flushes
			}
			for at := 1; at <= flushes; at++ {
				c := dirs(t)
				must(t, Init(c))
				s := openStore(t, c)
				must(t, s.Update(t.Context(), func(d *Data) error { *d = linked(); return nil }))
				if phase == "recovery" {
					must(t, s.Shutdown(t.Context()))
					var err error
					s, err = acquire(c)
					must(t, err)
				}
				n := 0
				s.syncFile = func(f *os.File) error {
					n++
					if n == at {
						return errors.New("flush failure")
					}
					return f.Sync()
				}
				var err error
				switch phase {
				case "revoke":
					err = s.Revoke(t.Context(), Digest{2})
				case "replay":
					err = s.UpdateGrant(t.Context(), func(tx *GrantTransaction) error {
						tx.Grant = nil
						return nil
					})
				case "replace":
					err = s.Update(t.Context(), func(d *Data) error {
						d.Grant = &Grant{
							Binding: d.Grant.Binding, Generation: Digest{11},
							Access: Digest{12}, Refresh: Digest{13}, ConsumedCode: Digest{14},
							AccessExpires: 300, RefreshExpires: 500,
						}
						return nil
					})
				case "unlink":
					err = s.Update(t.Context(), func(d *Data) error {
						d.Grant = nil
						return nil
					})
				case "recovery":
					err = s.reset()
				}
				s.Close()
				if err == nil {
					t.Fatalf("%s accepted failed flush %d", phase, at)
				}
				// Even a failed directory sync after publishing the clean
				// record must prevent restart after grant invalidation.
				mustBlock := phase != "recovery" || at <= 4
				if mustBlock {
					for range 2 {
						if _, err := Open(c); !errors.Is(err, ErrInvalid) {
							t.Fatalf("%s reopened unconfirmed pair at flush %d: %v", phase, at, err)
						}
					}
				}
				must(t, Recover(c))
				must(t, openStore(t, c).Shutdown(t.Context()))
			}
		})
	}
}

func TestPhase1RenameFailureFailsClosed(t *testing.T) {
	c := dirs(t)
	must(t, Init(c))
	s := openStore(t, c)
	must(t, s.Update(t.Context(), func(d *Data) error { *d = linked(); return nil }))

	// Force Phase 1 Rename(".installation.json.tmp", "installation.json") to fail
	// with EISDIR by replacing installation.json with a directory after stage sync.
	instPath := filepath.Join(c.InstallationDir, "installation.json")
	backup, err := os.ReadFile(instPath)
	must(t, err)
	staged := false
	s.syncFile = func(f *os.File) error {
		if err := f.Sync(); err != nil {
			return err
		}
		if !staged && filepath.Base(f.Name()) == s.installation.temporary() {
			staged = true
			must(t, os.Remove(instPath))
			must(t, os.Mkdir(instPath, 0o700))
		}
		return nil
	}
	if err := s.UpdateGrant(t.Context(), func(tx *GrantTransaction) error {
		tx.Grant = nil
		return nil
	}); err == nil {
		t.Fatal("accepted failed phase 1 rename")
	}
	s.Close()

	// Restore the original clean installation.json; the preserved .tmp file must
	// still block startup until offline recovery runs.
	must(t, os.Remove(instPath))
	must(t, os.WriteFile(instPath, backup, 0o600))
	if _, err := Open(c); !errors.Is(err, ErrInvalid) {
		t.Fatalf("restarted after failed phase 1 rename: %v", err)
	}
	must(t, Recover(c))
	must(t, openStore(t, c).Shutdown(t.Context()))
}

// An ordinary issue or rotation can publish a consistent pair before the
// last directory flush fails. Invalidation must leave a recovery barrier
// even if every subsequent flush (including that barrier's) fails too.
func TestGrantPersistentFlushFailure(t *testing.T) {
	for _, phase := range []string{"issue", "rotate", "revoke", "replace"} {
		t.Run(phase, func(t *testing.T) {
			c := dirs(t)
			must(t, Init(c))
			s := openStore(t, c)
			if phase != "issue" {
				must(t, s.Update(t.Context(), func(d *Data) error { *d = linked(); return nil }))
			}
			before := read(t, s)
			invalidating := phase == "revoke" || phase == "replace"
			last := 4
			if invalidating {
				last = 6
			}
			n := 0
			s.syncFile = func(f *os.File) error {
				n++
				if n >= last {
					return errors.New("persistent flush failure")
				}
				return f.Sync()
			}
			err := s.UpdateGrant(t.Context(), func(tx *GrantTransaction) error {
				switch phase {
				case "issue":
					tx.Grant = linked().Grant
				case "rotate":
					tx.Grant.Access, tx.Grant.Refresh = Digest{12}, Digest{13}
				case "revoke":
					tx.Grant = nil
				case "replace":
					tx.Grant.Access, tx.Grant.Refresh, tx.Grant.Generation, tx.Grant.ConsumedCode = Digest{12}, Digest{13}, Digest{14}, Digest{15}
				}
				return nil
			})
			if err == nil || n < last {
				t.Fatalf("expected failure at flush %d, saw %d flushes", last, n)
			}
			select {
			case <-s.Failed():
			default:
				t.Fatal("missing terminal signal")
			}
			if _, err := s.Read(t.Context()); err == nil {
				t.Fatal("served failed store")
			}
			s.Close()
			for range 2 {
				if invalidating {
					if _, err := Open(c); !errors.Is(err, ErrInvalid) {
						t.Fatalf("reopened after failed invalidation: %v", err)
					}
					continue
				}
				r := openStore(t, c)
				v := read(t, r)
				r.Close()
				g := v.Data.Grant
				if v.Revision != before.Revision+1 || g == nil {
					t.Fatal("lost published grant")
				}
				if phase == "issue" && !reflect.DeepEqual(g, linked().Grant) {
					t.Fatal("unexpected initial grant")
				}
				if phase == "rotate" && (g.Generation != before.Data.Grant.Generation || g.Access != (Digest{12}) || g.Refresh != (Digest{13}) || len(g.Spent) != 1 || g.Spent[0] != before.Data.Grant.Refresh) {
					t.Fatal("inconsistent rotation or replay history")
				}
			}
		})
	}
}
