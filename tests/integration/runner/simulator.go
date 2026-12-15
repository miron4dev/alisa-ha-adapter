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
	defer control.Close()
	admin := http.NewServeMux()
	admin.HandleFunc("PUT /", func(w http.ResponseWriter, r *http.Request) {
		var script []simulator.Session
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&script) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		s.Reset(script)
		w.WriteHeader(http.StatusNoContent)
	})
	admin.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(s.Journal())
	})
	private := http.Server{Handler: admin, ReadTimeout: 3 * time.Second, WriteTimeout: 3 * time.Second}
	public := http.Server{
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
	defer resp.Body.Close()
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
	defer resp.Body.Close()
	var records []simulator.Record
	if resp.StatusCode != http.StatusOK || json.NewDecoder(resp.Body).Decode(&records) != nil || records == nil {
		return nil, errAssertion
	}
	return records, nil
}

func (m mock) prepareSimulator() error {
	// Even the runner's valid WireMock credentials cannot access its admin API here.
	resp, err := m.request("GET", "/__admin/requests", "", true)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		return errAssertion
	}
	wrong, err := newMock(ha, "dialogs")
	if err != nil {
		return err
	}
	resp, err = wrong.request("GET", "/", "", false)
	if resp != nil {
		resp.Body.Close()
	}
	var unknown x509.UnknownAuthorityError
	if !errors.As(err, &unknown) {
		return errAssertion
	}
	return program()
}
