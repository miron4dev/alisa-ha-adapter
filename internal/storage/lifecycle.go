package storage

import "context"

// A marker transition never advances the revision or rewrites state.
func (s *Store) mark(marker string) error {
	next := s.current
	next.Marker = marker
	raw, err := marshalJSON(next)
	if err != nil || len(raw) > maxRecordBytes {
		return s.fail(errCommit)
	}
	if err := s.replace(s.installation, raw, false); err != nil {
		return s.fail(err)
	}
	s.current = next
	s.currentRaw = raw
	return nil
}

// Failed closes on terminal failure, including when a drain times out.
func (s *Store) Failed() <-chan struct{} { return s.failed }

func (s *Store) closeWork() {
	s.closeOnce.Do(func() { close(s.closed) })
}

func (s *Store) fail(err error) error {
	s.gate.Lock()
	defer s.gate.Unlock()
	if s.err == nil {
		s.err = err
		close(s.failed)
		s.closeWork()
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

// Do tracks work outside the writer lock. The callback receives a context that
// cancels when parent ctx cancels or when the store stops or fails. Transport
// errors (e.g. HA downtime) do not poison storage or prevent reconnect.
func (s *Store) Do(ctx context.Context, work func(context.Context) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.admit(); err != nil {
		return err
	}
	defer s.work.Done()

	workCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		select {
		case <-s.closed:
			cancel()
		case <-done:
		}
	}()
	defer func() {
		close(done)
		<-exited
		cancel()
	}()
	return work(workCtx)
}

// Revoke removes only the expected generation using a two-phase protocol.
// Phase 1 durably writes marker="revoking" to installation.json before mutating
// state so any crash, cancellation, or I/O failure before durable invalidation
// blocks future startup until offline recovery completes.
func (s *Store) Revoke(ctx context.Context, generation Digest) error {
	if err := s.admit(); err != nil {
		return err
	}
	defer s.work.Done()
	s.mu.Lock()
	defer s.mu.Unlock()

	v, err := s.checkLive()
	if err != nil {
		return err
	}
	if v.Data.Grant == nil || v.Data.Grant.Generation != generation {
		return nil
	}
	if err := s.mark(markerRevoking); err != nil {
		return err
	}
	if ctx.Err() != nil {
		return s.fail(errCommit)
	}
	v.Data.Grant = nil
	v.Data.Requests = nil
	v.Data.Notifications = Notifications{}
	v.Revision++
	return s.commit(v, false)
}

func (s *Store) stop() bool {
	s.gate.Lock()
	defer s.gate.Unlock()
	if s.stopping {
		return false
	}
	s.stopping = true
	s.closeWork()
	return true
}

func (s *Store) release() {
	s.installation.close()
	s.state.close()
}

// Close stops admission, waits for active operations to finish, and releases locks.
// Safe for deferred cleanup.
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

// Shutdown stops admission, cancels tracked Do work, waits for active operations
// to drain within ctx, and performs a final on-disk integrity check before
// releasing locks.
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
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.failure(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return s.fail(err)
	}
	return s.verifyDisk()
}
