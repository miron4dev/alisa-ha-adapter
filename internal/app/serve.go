package app

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/internal/broker"
	"github.com/miron4dev/alisa-ha-adapter/internal/config"
	"github.com/miron4dev/alisa-ha-adapter/internal/device"
	"github.com/miron4dev/alisa-ha-adapter/internal/homeassistant"
	"github.com/miron4dev/alisa-ha-adapter/internal/oauth"
	"github.com/miron4dev/alisa-ha-adapter/internal/storage"
	"github.com/miron4dev/alisa-ha-adapter/internal/yandex"
)

// Leave five seconds of the Compose stop grace period for process exit.
const drainTimeout = 25 * time.Second

var errStopped = errors.New("adapter stopped unexpectedly; keep offline and follow offline recovery procedure")

// Listener errors can contain bind addresses and private socket paths. Only
// fixed component codes cross the worker boundary into logs and CLI errors.
type runFault string

const (
	publicFailure  runFault = "public_listener_failed"
	controlFailure runFault = "control_listener_failed"
	monitorFailure runFault = "monitor_failure"
	storageFailure runFault = "storage_failure"
)

func (f runFault) Error() string { return string(f) }

func listenerResult(err error, failure runFault) runFault {
	if err == nil || errors.Is(err, http.ErrServerClosed) {
		return ""
	}
	return failure
}

// Serve completes all local checks and durable startup before opening either
// listener or contacting HA.
func Serve(ctx context.Context, path string, stdout io.Writer) error {
	c, err := config.Load(path)
	if err != nil {
		return err
	}
	var (
		reg *device.Registry
		ha  *homeassistant.Client
		bc  *broker.Client
	)
	if c.UsesBroker() {
		reg, err = device.CompileLogical(c.Devices)
		if err != nil {
			return err
		}
		bc, err = broker.NewClient(c.Broker, broker.ClientOptions{})
		if err != nil {
			return err
		}
	} else {
		reg, err = device.Compile(c.Devices)
		if err != nil {
			return err
		}
		ha, err = homeassistant.New(c.HomeAssistant, reg)
		if err != nil {
			return err
		}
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
	a := &adapter{cfg: c, reg: reg, ha: ha, broker: bc, store: store}
	if bc != nil {
		a.brokerState = newBrokerRuntimeState()
	}
	if err := a.restore(ctx, c); err != nil {
		return a.abandonStartup(ctx, err)
	}

	// No worker has been admitted yet. A bind error can finish an empty
	// drain without forcing destructive recovery for a port conflict.
	private, err := lock.listen(ctx)
	if err != nil {
		return a.abandonStartup(ctx, err)
	}
	defer func() { _ = private.Close() }()
	public, err := (&net.ListenConfig{}).Listen(ctx, "tcp", c.Listen)
	if err != nil {
		_ = private.Close()
		return a.abandonStartup(ctx, errors.New("public HTTPS listener unavailable"))
	}
	return a.run(ctx, c, public, private, stdout, drainTimeout)
}

func (a *adapter) abandonStartup(ctx context.Context, cause error) error {
	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), drainTimeout)
	defer cancel()
	return errors.Join(cause, a.store.Shutdown(shutdownCtx))
}

func (a *adapter) run(ctx context.Context, c *config.Config, public, private net.Listener, stdout io.Writer, timeout time.Duration) error {
	logs := newLogQueue(128)
	logCtx, stopLogs := context.WithCancel(context.WithoutCancel(ctx))
	defer stopLogs()
	logged := make(chan struct{})
	go logs.run(logCtx, stdout, logged)
	a.log = slog.New(slog.NewJSONHandler(logs, nil))
	pairing := oauth.NewPairing(c.Yandex.OAuthClientID, a.identity)
	grants := oauth.NewService(pairing, c.Yandex, a.store)
	if a.broker != nil {
		grants.SetBrokerHooks(oauth.BrokerHooks{
			Confirm:  a.brokerConfirmed,
			OnCancel: a.broker.CancelActions,
			OnDrain:  a.broker.DrainActions,
			OnWarn:   a.logDrainWarning,
		})
	}
	a.grants = grants
	mux := http.NewServeMux()
	mux.HandleFunc("/oauth/authorize", pairing.Authorize)
	mux.HandleFunc("/oauth/token", grants.Token)
	mux.HandleFunc("POST /v1.0/user/unlink", grants.Unlink)
	mux.HandleFunc("GET /v1.0/user/devices", grants.User(a.discovery))
	mux.HandleFunc("POST /v1.0/user/devices/action", grants.User(a.action))
	mux.HandleFunc("POST /v1.0/user/devices/query", grants.User(a.query))
	mux.HandleFunc("/v1.0/user/", grants.User(func(w http.ResponseWriter, r *http.Request, _ oauth.Identity) {
		http.NotFound(w, r)
	}))
	a.public = yandex.NewServer(c, mux, a.log)
	control := controlServer(a.health, grants.OpenPairing, grants.RevokeLocalWithReport)
	worker, stop := context.WithCancel(context.WithoutCancel(ctx))
	defer stop()
	a.checkDiscoveryChange(worker, a.savedApprovals())
	// Collect both Serve loops (including the certificate reloader), both
	// HTTP drains, grant expiry and the HA monitor under one deadline.
	done := make(chan runFault, 6)
	go func() {
		if grants.Run(worker) != nil {
			done <- storageFailure
			return
		}
		done <- ""
	}()
	go func() { done <- listenerResult(a.public.Serve(public), publicFailure) }()
	go func() { done <- listenerResult(control.Serve(private), controlFailure) }()
	go func() {
		// The monitor can stop unexpectedly or fail to persist approvals.
		var err error
		if a.broker != nil {
			err = a.monitorBroker(worker)
		} else {
			err = a.monitor(worker)
		}
		switch {
		case err == nil:
			done <- ""
		case errors.Is(err, errStopped):
			done <- monitorFailure
		default:
			done <- storageFailure
		}
	}()
	a.log.Info("started")

	remaining := cap(done)
	var fault runFault
	select {
	case <-ctx.Done():
	case <-a.store.Failed():
		fault = storageFailure
	case fault = <-done:
		remaining--
		if fault == "" {
			fault = "unexpected_stop"
		}
	}
	pairing.Stop()
	drain, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	defer cancel()
	stop()
	go func() { done <- listenerResult(a.public.Shutdown(drain), publicFailure) }()
	go func() { done <- listenerResult(control.Shutdown(drain), controlFailure) }()
	a.log.Info("stopping", "terminal_failure", fault != "", "fault", string(fault))
	var cause error
	if fault != "" {
		cause = fault
	}
	for range remaining {
		select {
		case failure := <-done:
			if failure != "" && !errors.Is(cause, failure) {
				a.log.Error("shutdown_failed", "fault", string(failure))
				cause = errors.Join(cause, failure)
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
	if cause != nil {
		// Stop admission and wait up to the drain deadline without verifying
		// the store after a listener, monitor or storage failure.
		_ = a.store.Abort(drain)
		return errors.Join(errStopped, cause)
	}
	if err := a.store.Shutdown(drain); err != nil {
		return errors.Join(errStopped, err)
	}
	return nil
}
