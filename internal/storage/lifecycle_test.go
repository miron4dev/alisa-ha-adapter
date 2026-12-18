package storage

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"syscall"
	"testing"
	"time"
)

func TestCleanRestart(t *testing.T) {
	c := dirs(t)
	must(t, Init(c))
	initial := pair(t, c)
	s := openStore(t, c)
	running := pair(t, c)
	var r record
	must(t, json.Unmarshal([]byte(initial[1]), &r))
	r.Marker = "running"
	if running != [2]string{initial[0], encode(t, r)} {
		t.Fatal("startup changed more than the marker")
	}
	must(t, s.Update(func(d *Data) error { *d = linked(); return nil }))
	want := read(t, s)
	offline := errors.New("HA offline")
	if s.Do(func(context.Context) error { return offline }) != offline {
		t.Fatal("lost transport error")
	}
	must(t, s.Do(func(ctx context.Context) error { return ctx.Err() }))
	must(t, s.Shutdown(t.Context()))
	if err := s.Do(func(context.Context) error { t.Fatal("work after shutdown"); return nil }); err == nil {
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
	must(t, s.Update(func(d *Data) error { *d = linked(); return nil }))
	worker := make(chan error, 1)
	ready := make(chan struct{})
	go func() {
		worker <- s.Do(func(ctx context.Context) error {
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
	if err := <-worker; err != context.Canceled {
		t.Fatal("worker was not cancelled")
	}
	if err := s.Update(func(*Data) error { t.Fatal("new writer"); return nil }); err != errClosed {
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
		done <- s.Update(func(*Data) error {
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
	if err := Recover(c); err != ErrBusy {
		t.Fatal("released lock with live writer", err)
	}
	close(resume)
	if <-done == nil || s.Shutdown(t.Context()) == nil {
		t.Fatal("late writer or second shutdown succeeded")
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		_, err := Open(c)
		if err != ErrBusy || time.Now().After(deadline) {
			if err != ErrInvalid {
				t.Fatal("timed-out run reopened or did not release locks", err)
			}
			break
		}
		time.Sleep(time.Millisecond)
	}
}

// Abort is the terminal-failure stop. It drains like Shutdown but must leave
// the run unclean so the next start requires offline recovery.
func TestAbortNeverMarksClean(t *testing.T) {
	c := dirs(t)
	must(t, Init(c))
	s := openStore(t, c)
	must(t, s.Update(func(d *Data) error { *d = linked(); return nil }))
	running := pair(t, c)
	worker := make(chan error, 1)
	ready := make(chan struct{})
	go func() {
		worker <- s.Do(func(ctx context.Context) error {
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
	if err := s.Update(func(*Data) error { t.Fatal("new writer"); return nil }); err == nil {
		t.Fatal("admission still open")
	}
	if s.Abort(t.Context()) != errClosed || s.Shutdown(t.Context()) != errClosed {
		t.Fatal("stopped store finalized again")
	}
	if pair(t, c) != running {
		t.Fatal("abort rewrote the store or published a clean marker")
	}
	// Both locks are free, but the unclean run must not reopen.
	if _, err := Open(c); err != ErrInvalid {
		t.Fatal("aborted run reopened without recovery", err)
	}
	must(t, Recover(c))
}

func TestAbortTimeout(t *testing.T) {
	c := dirs(t)
	must(t, Init(c))
	s := openStore(t, c)
	running := pair(t, c)
	writing, resume := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- s.Update(func(d *Data) error {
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
	if err := Recover(c); err != ErrBusy {
		t.Fatal("released lock with live writer", err)
	}
	close(resume)
	if err := <-done; !errors.Is(err, errClosed) {
		t.Fatal("late writer committed after abort", err)
	}
	if pair(t, c) != running {
		t.Fatal("late writer changed the store")
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		_, err := Open(c)
		if err != ErrBusy || time.Now().After(deadline) {
			if err != ErrInvalid {
				t.Fatal("aborted run reopened or did not release locks", err)
			}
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
			must(t, s.Update(func(d *Data) error { *d = linked(); return nil }))
			before := pair(t, c)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch stage {
			case "cancelled":
				cancel()
			case "permissions":
				must(t, os.Chmod(c.StateDir, 0500))
				must(t, os.Chmod(c.InstallationDir, 0500))
			case "between commits":
				s.syncFile = func(f *os.File) error {
					if filepath.Base(f.Name()) == s.installation.temporary() {
						return errors.New("flush failure")
					}
					return f.Sync()
				}
			}
			err := s.Revoke(ctx, Digest{2})
			must(t, os.Chmod(c.StateDir, 0700))
			must(t, os.Chmod(c.InstallationDir, 0700))
			if err == nil || s.ctx.Err() == nil || s.Revoke(t.Context(), Digest{2}) == nil {
				t.Fatal("unsafe run continued")
			}
			select {
			case <-s.Failed():
			default:
				t.Fatal("no failure signal")
			}
			if s.Shutdown(t.Context()) == nil {
				t.Fatal("clean shutdown after failed revoke")
			}
			after := pair(t, c)
			if after[1] != before[1] || (after[0] != before[0]) != (stage == "between commits") {
				t.Fatal("unexpected failed commit boundary")
			}
			for range 2 {
				if _, err := Open(c); err != ErrInvalid || pair(t, c) != after {
					t.Fatal("restarted after failed revoke")
				}
			}
		})
	}
}

func TestLifecycleFlushFailure(t *testing.T) {
	for _, phase := range []string{"startup", "shutdown", "recovery"} {
		t.Run(phase, func(t *testing.T) {
			flushes := 2
			if phase == "shutdown" {
				flushes = 3
			} else if phase == "recovery" {
				flushes = 8
			}
			for at := 1; at <= flushes; at++ {
				c := dirs(t)
				must(t, Init(c))
				s, err := acquire(c)
				must(t, err)
				if phase == "shutdown" {
					must(t, s.start())
				}
				n := 0
				s.syncFile = func(f *os.File) error {
					n++
					if n == at {
						return errors.New("flush failure")
					}
					return f.Sync()
				}
				switch phase {
				case "startup":
					err = s.start()
				case "shutdown":
					err = s.Shutdown(t.Context())
				case "recovery":
					err = s.reset()
				}
				s.Close()
				if err == nil {
					t.Fatal("accepted failed flush", at)
				}
				// Failure before the first startup rename never began a run.
				if phase != "startup" || at != 1 {
					for range 2 {
						if _, err := Open(c); err != ErrInvalid {
							t.Fatal("reopened unconfirmed pair", at, err)
						}
					}
				}
				must(t, Recover(c))
				must(t, openStore(t, c).Shutdown(t.Context()))
			}
		})
	}
}

func TestLostDirectoryAccessAtFinalFlush(t *testing.T) {
	c := dirs(t)
	must(t, Init(c))
	s := openStore(t, c)
	n := 0
	s.syncFile = func(f *os.File) error {
		n++
		if n == 3 {
			must(t, os.Chmod(c.InstallationDir, 0500))
			return errors.New("lost access")
		}
		return f.Sync()
	}
	err := s.Shutdown(t.Context())
	must(t, os.Chmod(c.InstallationDir, 0700))
	if err == nil {
		t.Fatal("acknowledged failed final flush")
	}
	for range 2 {
		if _, err := Open(c); err != ErrInvalid {
			t.Fatal("accepted unconfirmed clean marker", err)
		}
	}
	must(t, Recover(c))
}

func TestVisibleFinalWriteFailure(t *testing.T) {
	for _, tc := range []struct {
		name          string
		wantStateSync bool
		wantErr       error
	}{
		{"rename", false, errCommit},
		{"chmod", false, errCommit},
		{"rename sync fails", true, errCommit},
		{"chmod sync fails", true, errCommit},
		{"installation unavailable", true, errCommit},
		{"state sync fails", true, errQuarantine},
		{"both unavailable", false, errQuarantine},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := dirs(t)
			must(t, Init(c))
			s := openStore(t, c)
			must(t, s.Update(func(d *Data) error { *d = linked(); return nil }))
			old := read(t, s)
			var visible, stateSync bool
			s.writeFinal = func(f *os.File, data []byte) (int, error) {
				_, err := f.Write(data)
				must(t, err)
				visible = true
				// Closing individual handles denies the corresponding operations
				// without changing on-disk permissions or releasing either lock.
				switch tc.name {
				case "rename", "rename sync fails":
				case "chmod", "chmod sync fails":
					must(t, s.installation.root.Close())
				default:
					must(t, s.installation.root.Close())
					must(t, f.Close())
					if tc.name == "both unavailable" {
						must(t, s.state.root.Close())
					}
				}
				return 0, syscall.EIO
			}
			s.syncFile = func(f *os.File) error {
				if visible {
					if f == s.state.lock {
						stateSync = true
						if tc.name == "state sync fails" {
							return syscall.EIO
						}
					} else if tc.name == "rename sync fails" || tc.name == "chmod sync fails" {
						return syscall.EIO
					}
				}
				return f.Sync()
			}
			err := s.Shutdown(t.Context())
			if !visible || err != tc.wantErr || stateSync != tc.wantStateSync {
				t.Fatalf("visible=%t, error=%v, state directory sync=%t", visible, err, stateSync)
			}
			select {
			case <-s.Failed():
			default:
				t.Fatal("final write failure was not latched")
			}
			if tc.name == "both unavailable" {
				// There was nowhere to persist the failure. Do not start it.
				r := s.current
				r.Marker = "clean"
				if pair(t, c) != [2]string{encode(t, old), encode(t, r)} {
					t.Fatal("expected an indistinguishable clean pair")
				}
			} else {
				for range 2 {
					if _, err := Open(c); err != ErrInvalid {
						t.Fatalf("reopened linked pair after failed write: %v", err)
					}
				}
			}
			must(t, Recover(c))
			checkReset(t, c, old.InstallationID)
		})
	}
}
