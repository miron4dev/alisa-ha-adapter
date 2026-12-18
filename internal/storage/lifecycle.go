package storage

import (
	"context"
	"encoding/json"
	"errors"
)

func (s *Store) start() error {
	if _, err := s.verify(); err != nil {
		return err
	}
	if err := s.mark(context.Background(), "running"); err != nil {
		return err
	}
	_, err := s.verify()
	return err
}

// A marker transition never advances the revision or rewrites state.
func (s *Store) mark(ctx context.Context, marker string) error {
	next := s.current
	next.Marker = marker
	raw, err := json.Marshal(next)
	if err != nil {
		return s.fail(errCommit)
	}
	if marker == "clean" {
		err = s.publishClean(ctx, raw)
	} else {
		err = s.replace(s.installation, raw, false)
	}
	if err != nil {
		return s.fail(err)
	}
	s.current = next
	return nil
}

// Failed closes on terminal failure, including when a drain times out.
func (s *Store) Failed() <-chan struct{} { return s.failed }

func (s *Store) fail(err error) error {
	s.gate.Lock()
	defer s.gate.Unlock()
	if s.err == nil {
		s.err = err
		close(s.failed)
		s.cancel()
	}
	return s.err
}

func (s *Store) failure() error {
	s.gate.Lock()
	defer s.gate.Unlock()
	return s.err
}

func (s *Store) admit() error {
	s.gate.Lock()
	defer s.gate.Unlock()
	if s.err != nil {
		return s.err
	}
	if s.stopping {
		return errClosed
	}
	s.work.Add(1)
	return nil
}

// Do tracks work outside the writer lock. The callback must honor cancellation
// and join its children before returning. Transport errors (e.g. HA downtime)
// do not poison storage or prevent reconnect.
func (s *Store) Do(work func(context.Context) error) error {
	if err := s.admit(); err != nil {
		return err
	}
	defer s.work.Done()
	return work(s.ctx)
}

// Revoke removes only the expected generation. Once admitted, interruption
// before durable invalidation makes the run unsafe even if no bytes changed.
func (s *Store) Revoke(ctx context.Context, generation Digest) error {
	if err := s.admit(); err != nil {
		return err
	}
	defer s.work.Done()
	completed := false
	defer func() {
		if !completed {
			s.fail(errCommit)
		}
	}()
	err := s.update(func(d *Data) error {
		if d.Grant == nil || d.Grant.Generation != generation {
			return errStaleGrant
		}
		if ctx.Err() != nil {
			return s.fail(errCommit)
		}
		d.Grant = nil
		return nil
	})
	completed = err == nil || err == errStaleGrant
	if err == errStaleGrant {
		return nil
	}
	return err
}

var errStaleGrant = errors.New("grant no longer current")

func (s *Store) stop() bool {
	s.gate.Lock()
	defer s.gate.Unlock()
	if s.stopping {
		return false
	}
	s.stopping = true
	s.cancel()
	return true
}

func (s *Store) release() {
	s.installation.close()
	s.state.close()
}

// Close abandons the run without writing. Safe for deferred cleanup.
func (s *Store) Close() {
	if s.stop() {
		s.work.Wait()
		s.release()
	}
}

// Abort stops admission, cancels tracked work, latches terminal failure, and
// waits for active operations only up to ctx. Unlike Shutdown, it never marks
// the run clean; unlike Close, it never blocks past the drain deadline.
func (s *Store) Abort(ctx context.Context) error {
	if !s.stop() {
		return errClosed
	}
	err := s.fail(errClosed)
	drained := make(chan struct{})
	go func() {
		s.work.Wait()
		close(drained)
	}()
	select {
	case <-ctx.Done():
		go func() {
			<-drained
			s.release()
		}()
		return ctx.Err()
	case <-drained:
		s.release()
		return err
	}
}

// Shutdown stops admission and cancels work. Only the first caller can
// finalize. A late writer can never turn a timed-out drain into a clean stop.
func (s *Store) Shutdown(ctx context.Context) error {
	if !s.stop() {
		return errClosed
	}
	drained := make(chan struct{})
	go func() {
		s.work.Wait()
		close(drained)
	}()
	select {
	case <-ctx.Done():
		err := s.fail(ctx.Err())
		go func() {
			<-drained
			s.release()
		}()
		return err
	case <-drained:
	}
	defer s.release()
	// Every update already flushed both files. Verify the last durable
	// revision after all writers have left, including any revocation.
	if _, err := s.verify(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return s.fail(err)
	}
	return s.mark(ctx, "clean")
}
