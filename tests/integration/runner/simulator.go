package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"sync/atomic"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/tests/simulator"
)

const controlSocket = "/control/ha.sock"

// The socket volume is shared only with the runner after offline setup.
func serveSimulator() error {
	token, err := os.ReadFile("/roots/ha_token")
	if err != nil {
		return err
	}
	backend, err := newMock("ha-rest", "ha-rest")
	if err != nil {
		return err
	}
	target := &url.URL{Scheme: "https", Host: backend.host}
	// A pooled connection can make the Go transport replay a GET after
	// WireMock resets it. Preserve one journal entry per incoming attempt.
	backend.client.Transport.(*http.Transport).DisableKeepAlives = true
	proxy := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(target)
			r.Out.Host = r.In.Host
		},
		Transport:    backend.client.Transport,
		ErrorHandler: func(http.ResponseWriter, *http.Request, error) { panic(http.ErrAbortHandler) },
	}
	s := simulator.New(string(token), proxy)
	// A container restart can leave the old socket in the project volume.
	if err := os.Remove(controlSocket); err != nil && !os.IsNotExist(err) {
		return err
	}
	control, err := net.Listen("unix", controlSocket)
	if err != nil {
		return err
	}
	defer func() { _ = control.Close() }()
	// Synchronize updates with external health observations, without
	// sleeps between compact events or any adapter-side test hooks.
	live := make(chan simulator.Frame)
	reset := func(script []simulator.Session) {
		for i := range script {
			script[i].Live = live
		}
		s.Reset(script)
	}
	if _, err := os.Stat("/control/restarted"); err == nil {
		reset([]simulator.Session{{Frames: []simulator.Frame{buildSnapshot("household", true)}}})
	} else if !os.IsNotExist(err) {
		return err
	}
	// Include even failed TLS handshakes in offline-start assertions.
	var connections atomic.Uint64
	admin := http.NewServeMux()
	admin.HandleFunc("GET /silent", func(w http.ResponseWriter, r *http.Request) {
		if connections.Load() != 0 {
			w.WriteHeader(http.StatusConflict)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	admin.HandleFunc("POST /frame", func(w http.ResponseWriter, r *http.Request) {
		var frame simulator.Frame
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&frame) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		select {
		case live <- frame:
			w.WriteHeader(http.StatusNoContent)
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
			w.WriteHeader(http.StatusConflict)
		}
	})
	admin.HandleFunc("POST /acknowledge-probe", func(w http.ResponseWriter, r *http.Request) {
		if !s.AcknowledgeProbe() {
			w.WriteHeader(http.StatusConflict)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	admin.HandleFunc("PUT /", func(w http.ResponseWriter, r *http.Request) {
		var script []simulator.Session
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&script) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		reset(script)
		connections.Store(0)
		w.WriteHeader(http.StatusNoContent)
	})
	admin.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		if s.BlockedAdmin() != 0 {
			w.WriteHeader(http.StatusConflict)
			return
		}
		_ = json.NewEncoder(w).Encode(s.Journal())
	})
	private := http.Server{Handler: admin, ReadTimeout: 3 * time.Second, WriteTimeout: 3 * time.Second}
	public := http.Server{
		ConnState: func(_ net.Conn, state http.ConnState) {
			if state == http.StateNew {
				connections.Add(1)
			}
		},
		Addr: ":443", Handler: s, ErrorLog: log.New(io.Discard, "", 0),
		ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second,
	}
	failures := make(chan error, 2)
	go func() { failures <- private.Serve(control) }()
	go func() { failures <- public.ListenAndServeTLS("/keys/chain.pem", "/keys/key.pem") }()
	return <-failures
}

var controlClient = &http.Client{
	Timeout: 3 * time.Second,
	Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", controlSocket)
	}},
}

func waitSimulator() error {
	deadline := time.Now().Add(10 * time.Second)
	for {
		resp, err := controlClient.Get("http://control/")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
		}
		if time.Now().After(deadline) {
			return errAssertion
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func program(sessions ...simulator.Session) error {
	body, err := json.Marshal(sessions)
	if err != nil {
		return err
	}
	req, err := http.NewRequest("PUT", "http://control/", bytes.NewReader(body))
	if err != nil {
		return err
	}
	resp, err := controlClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusNoContent {
		return errAssertion
	}
	return nil
}

func journal() ([]simulator.Record, error) {
	resp, err := controlClient.Get("http://control/")
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	var records []simulator.Record
	if resp.StatusCode != http.StatusOK || json.NewDecoder(resp.Body).Decode(&records) != nil || records == nil {
		return nil, errAssertion
	}
	return records, nil
}

func (m mock) probeAdmin() error {
	// A forwarded probe would get WireMock's 401 instead of the simulator's 404.
	req, err := http.NewRequest("GET", "https://"+m.host+"/__admin/requests", nil)
	if err != nil {
		return err
	}
	req.SetBasicAuth("probe", "invalid")
	resp, err := m.client.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		return errAssertion
	}
	return nil
}

func (m mock) prepareSimulator() error {
	if err := m.probeAdmin(); err != nil {
		return err
	}
	ack, err := controlClient.Post("http://control/acknowledge-probe", "", nil)
	if err != nil {
		return err
	}
	_ = ack.Body.Close()
	if ack.StatusCode != http.StatusNoContent {
		return errAssertion
	}
	wrong, err := newMock(ha, "dialogs")
	if err != nil {
		return err
	}
	resp, err := wrong.request("GET", "/", "", false)
	if resp != nil {
		_ = resp.Body.Close()
	}
	var unknown x509.UnknownAuthorityError
	if !errors.As(err, &unknown) {
		return errAssertion
	}
	return program()
}
