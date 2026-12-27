// The HTTPS client runs inside the isolated network without Docker access.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"syscall"
	"time"
)

const (
	ha       = "ha.test"
	dialogs  = "dialogs.yandex.net"
	redirect = "https://social.yandex.net/broker/redirect"
)

var (
	errStream       = errors.New("stream assertion")
	errSubscription = errors.New("subscription journal")
	errWrite        = errors.New("write response")
	errJournal      = errors.New("REST journal")
)
var errAssertion = errors.New("mock assertion failed")

type mock struct {
	host   string
	client *http.Client
}

func newMock(host, trust string) (mock, error) {
	pem, err := os.ReadFile("/roots/" + trust + ".pem")
	if err != nil {
		return mock{}, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return mock{}, errAssertion
	}
	return mock{host, &http.Client{
		Timeout:       3 * time.Second,
		Transport:     &http.Transport{DisableCompression: true, TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

func (m mock) request(method, path, body string, admin bool) (*http.Response, error) {
	req, err := http.NewRequest(method, "https://"+m.host+path, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	if admin {
		if m.host != "ha-rest" && m.host != dialogs {
			return nil, errAssertion
		}
		req.SetBasicAuth("runner", os.Getenv("MOCK_PASSWORD"))
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	return m.client.Do(req)
}

func (m mock) admin(method, path, body string, out any) error {
	resp, err := m.request(method, "/__admin/"+path, body, true)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != 200 && resp.StatusCode != 201 && resp.StatusCode != 204 {
		return errAssertion
	}
	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	_, err = io.Copy(io.Discard, resp.Body)
	return err
}

type operation struct {
	Method, URL, Body string
}

func (m mock) verifyJournal(want ...operation) error {
	var journal struct {
		Requests []struct {
			WasMatched bool
			Request    operation
		}
	}
	if err := m.admin("GET", "requests", "", &journal); err != nil {
		return err
	}
	if journal.Requests == nil || len(journal.Requests) != len(want) {
		return errAssertion
	}
	// WireMock returns the newest operation first.
	for i, event := range journal.Requests {
		if !event.WasMatched || event.Request != want[len(want)-1-i] {
			return errAssertion
		}
	}
	return nil
}

func (m mock) reset() error {
	if err := m.admin("POST", "reset", "", nil); err != nil {
		return err
	}
	var result struct{ Mappings []json.RawMessage }
	if err := m.admin("GET", "mappings", "", &result); err != nil {
		return err
	}
	if result.Mappings == nil || len(result.Mappings) != 0 {
		return errAssertion
	}
	return m.verifyJournal()
}

func (m mock) prepare(other string, deadline time.Time) error {
	for {
		err := m.admin("GET", "mappings", "", nil)
		if err == nil {
			break
		}
		var cert *tls.CertificateVerificationError
		if time.Now().After(deadline) || errors.As(err, &cert) || errors.Is(err, errAssertion) {
			return err
		}
		time.Sleep(250 * time.Millisecond)
	}
	wrong, err := newMock(m.host, other)
	if err != nil {
		return err
	}
	resp, err := wrong.request("GET", "/__admin/mappings", "", false)
	if resp != nil {
		_ = resp.Body.Close()
	}
	var unknown x509.UnknownAuthorityError
	if !errors.As(err, &unknown) {
		return errAssertion
	}
	resp, err = m.request("GET", "/__admin/requests", "", false)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		return errAssertion
	}
	return m.reset()
}

func (m mock) probe(public mock) error {
	mapping := fmt.Sprintf(`{"request":{"method":"GET","url":"/probe"},"response":{"status":303,"headers":{"Location":%q}}}`, redirect)
	if err := m.admin("POST", "mappings", mapping, nil); err != nil {
		return err
	}
	resp, err := public.request("GET", "/probe", "", false)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != redirect {
		return errAssertion
	}
	if err := m.verifyJournal(operation{Method: "GET", URL: "/probe"}); err != nil {
		return err
	}
	return m.reset()
}

func run(action string) error {
	if action == "simulator" {
		return serveSimulator()
	}
	if action == "fixtures" {
		return fixtures()
	}
	if rest, ok := strings.CutPrefix(action, "store-"); ok {
		return offlineStore(rest)
	}
	if strings.HasPrefix(action, "broker-") {
		return runBrokerAction(action)
	}
	if action == "wait-simulator" {
		return waitSimulator()
	}
	if action == "prepare" {
		// UDP connect checks routing without sending packets.
		conn, err := net.Dial("udp4", "192.0.2.1:443")
		if conn != nil {
			_ = conn.Close()
		}
		if !errors.Is(err, syscall.ENETUNREACH) {
			return errAssertion
		}
	}
	deadline := time.Now().Add(40 * time.Second)
	for _, service := range []struct{ host, trust, other string }{{"ha-rest", "ha-rest", "dialogs"}, {dialogs, "dialogs", "ha"}} {
		m, err := newMock(service.host, service.trust)
		if err != nil {
			return err
		}
		public := m
		if m.host == "ha-rest" {
			public, err = newMock(ha, "ha")
			if err != nil {
				return err
			}
		}
		switch action {
		case "prepare":
			err = m.prepare(service.other, deadline)
			if err == nil && public.host == ha {
				err = public.prepareSimulator()
			}
		case "probe":
			err = m.probe(public)
		case "prepare-check":
			if public.host == ha {
				err = m.prepareCheck()
			}
		case "verify-check":
			if public.host == ha {
				err = m.verifyJournal(operation{Method: "GET", URL: "/api/config"}, operation{Method: "GET", URL: "/api/states/" + zone})
				if err == nil {
					err = m.reset()
				}
			}
		case "simulate":
			if public.host == ha {
				err = simulate(public, m)
			}
		case "verify", "silent":
			err = m.verifyJournal()
			if err == nil && public.host == ha {
				if action == "silent" {
					resp, e := controlClient.Get("http://control/silent")
					if e != nil {
						return e
					}
					_ = resp.Body.Close()
					if resp.StatusCode != http.StatusNoContent {
						return errAssertion
					}
				}
				records, e := journal()
				if e != nil || len(records) != 0 {
					return errAssertion
				}
			}
		case "blocked-admin":
			if public.host == ha {
				err = public.probeAdmin()
			}
		case "extra-write":
			if public.host == ha {
				err = public.extraWrite(m)
			}
		case "unexpected":
			resp, err := public.request("GET", "/unexpected?private=synthetic", "", false)
			if err != nil {
				return err
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusNotFound {
				return errAssertion
			}
		default:
			if public.host == ha {
				err = m.runtime(action)
			}
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func main() {
	if len(os.Args) != 2 {
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		// Only fixed exit codes leave this container, never URLs, traffic or secrets.
		var step readingFailure
		if errors.As(err, &step) {
			os.Exit(40 + int(step))
		}
		var cert *tls.CertificateVerificationError
		var dns *net.DNSError
		switch {
		case errors.As(err, &cert):
			os.Exit(10)
		case errors.As(err, &dns):
			os.Exit(12)
		case errors.Is(err, syscall.ECONNREFUSED):
			os.Exit(13)
		case os.IsTimeout(err):
			os.Exit(14)
		case errors.Is(err, errStream):
			os.Exit(16)
		case errors.Is(err, errSubscription):
			os.Exit(17)
		case errors.Is(err, errWrite):
			os.Exit(18)
		case errors.Is(err, errJournal):
			os.Exit(19)
		case errors.Is(err, errAssertion):
			os.Exit(15)
		case errors.Is(err, errReadPair):
			os.Exit(20)
		case errors.Is(err, errMissingGrant):
			os.Exit(21)
		case errors.Is(err, errWritePair):
			os.Exit(22)
		default:
			os.Exit(1)
		}
	}
}
