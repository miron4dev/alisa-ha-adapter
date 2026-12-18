package app

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/internal/config"
	"github.com/miron4dev/alisa-ha-adapter/internal/device"
	"github.com/miron4dev/alisa-ha-adapter/internal/homeassistant"
	"github.com/miron4dev/alisa-ha-adapter/internal/storage"
	"github.com/miron4dev/alisa-ha-adapter/internal/yandex"
)

// Leave five seconds of the Compose stop grace period for process exit.
const drainTimeout = 25 * time.Second

var errStopped = errors.New("adapter stopped unexpectedly; keep offline and follow offline recovery procedure")

// Serve completes all local checks and durable startup before opening either
// listener or contacting HA. Only the two public probes are enabled.
func Serve(ctx context.Context, path string, stdout io.Writer) error {
	c, err := config.Load(path)
	if err != nil {
		return err
	}
	reg, err := device.Compile(c.Devices)
	if err != nil {
		return err
	}
	ha, err := homeassistant.New(c.HomeAssistant, reg)
	if err != nil {
		return err
	}
	lock, err := lockControl()
	if err != nil {
		return err
	}
	defer func() { _ = lock.Close() }()
	store, err := storage.Open(c)
	if err != nil {
		return err
	}
	defer store.Close()
	a := &adapter{reg: reg, ha: ha, store: store}
	if err := a.restore(c); err != nil {
		return a.abandonStartup(err)
	}

	// No worker has been admitted yet. A bind error can finish an empty
	// drain without forcing destructive recovery for a port conflict.
	private, err := lock.listen()
	if err != nil {
		return a.abandonStartup(err)
	}
	defer func() { _ = private.Close() }()
	public, err := (&net.ListenConfig{}).Listen(ctx, "tcp", c.Listen)
	if err != nil {
		_ = private.Close()
		return a.abandonStartup(errors.New("public HTTPS listener unavailable"))
	}
	return a.run(ctx, c, public, private, stdout, drainTimeout)
}

func (a *adapter) abandonStartup(cause error) error {
	ctx, cancel := context.WithTimeout(context.Background(), drainTimeout)
	defer cancel()
	return errors.Join(cause, a.store.Shutdown(ctx))
}

func (a *adapter) run(ctx context.Context, c *config.Config, public, private net.Listener, stdout io.Writer, timeout time.Duration) error {
	logs := newLogQueue(128)
	logCtx, stopLogs := context.WithCancel(context.Background())
	defer stopLogs()
	logged := make(chan struct{})
	go logs.run(logCtx, stdout, logged)
	a.log = slog.New(slog.NewJSONHandler(logs, nil))
	a.public = yandex.NewServer(c, http.NotFoundHandler(), a.log)
	control := controlServer(a.health)
	worker, stop := context.WithCancel(context.Background())
	defer stop()
	// Collect both Serve loops (including the certificate reloader), both
	// HTTP drains and the HA monitor under one deadline.
	done := make(chan error, 5)
	serve := func(err error) {
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
		done <- err
	}
	go func() { serve(a.public.Serve(public)) }()
	go func() { serve(control.Serve(private)) }()
	go func() { done <- a.monitor(worker) }()
	a.log.Info("started")

	remaining := cap(done)
	var failure error
	var cause error
	select {
	case <-ctx.Done():
	case <-a.store.Failed():
		failure = errStopped
	case err := <-done:
		remaining--
		failure = errStopped
		cause = err
	}
	drain, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	stop()
	go func() { done <- a.public.Shutdown(drain) }()
	go func() { done <- control.Shutdown(drain) }()
	a.log.Info("stopping", "terminal_failure", failure != nil, "fault", faultCode(cause))
	for range remaining {
		select {
		case err := <-done:
			if err != nil {
				failure = errStopped
				cause = errors.Join(cause, err)
			}
		case <-drain.Done():
			logs.flush(drain, logged)
			stopLogs()
			// A timed-out shutdown closes admission permanently, even if a
			// blocked writer finishes after the deadline.
			return errors.Join(errStopped, cause, a.store.Shutdown(drain))
		}
	}
	logs.flush(drain, logged)
	stopLogs()
	if failure != nil {
		// Stop admission and wait up to the drain deadline without publishing a
		// clean marker after a listener, monitor or storage failure.
		_ = a.store.Abort(drain)
		return errors.Join(failure, cause)
	}
	if err := a.store.Shutdown(drain); err != nil {
		return errors.Join(errStopped, err)
	}
	return nil
}
