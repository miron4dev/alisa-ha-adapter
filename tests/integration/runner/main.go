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
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

func (m mock) request(method, path, body string, admin bool) (*http.Response, error) {
	req, err := http.NewRequest(method, "https://"+m.host+path, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	if admin {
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
	defer resp.Body.Close()
	if resp.StatusCode != 200 && resp.StatusCode != 201 && resp.StatusCode != 204 {
		return errAssertion
	}
	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	_, err = io.Copy(io.Discard, resp.Body)
	return err
}

func (m mock) verifyJournal(probe bool) error {
	var journal struct {
		Requests []struct {
			WasMatched bool
			Request    struct{ URL, Method string }
		}
	}
	if err := m.admin("GET", "requests", "", &journal); err != nil {
		return err
	}
	events := journal.Requests
	if probe {
		if len(events) != 1 || !events[0].WasMatched || events[0].Request.URL != "/probe" || events[0].Request.Method != "GET" {
			return errAssertion
		}
	} else if events == nil || len(events) != 0 {
		return errAssertion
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
	return m.verifyJournal(false)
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
		resp.Body.Close()
	}
	var unknown x509.UnknownAuthorityError
	if !errors.As(err, &unknown) {
		return errAssertion
	}
	resp, err = m.request("GET", "/__admin/requests", "", false)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		return errAssertion
	}
	return m.reset()
}

func (m mock) probe() error {
	mapping := fmt.Sprintf(`{"request":{"method":"GET","url":"/probe"},"response":{"status":303,"headers":{"Location":%q}}}`, redirect)
	if err := m.admin("POST", "mappings", mapping, nil); err != nil {
		return err
	}
	resp, err := m.request("GET", "/probe", "", false)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != redirect {
		return errAssertion
	}
	if err := m.verifyJournal(true); err != nil {
		return err
	}
	return m.reset()
}

func run(action string) error {
	if action == "fixtures" {
		return fixtures()
	}
	if action == "prepare" {
		// UDP connect checks routing without sending packets.
		conn, err := net.Dial("udp4", "192.0.2.1:443")
		if conn != nil {
			conn.Close()
		}
		if !errors.Is(err, syscall.ENETUNREACH) {
			return errAssertion
		}
	}
	deadline := time.Now().Add(40 * time.Second)
	for _, service := range []struct{ host, trust, other string }{{ha, "ha", "dialogs"}, {dialogs, "dialogs", "ha"}} {
		m, err := newMock(service.host, service.trust)
		if err != nil {
			return err
		}
		switch action {
		case "prepare":
			err = m.prepare(service.other, deadline)
		case "probe":
			err = m.probe()
		case "verify":
			err = m.verifyJournal(false)
		case "unexpected":
			resp, err := m.request("GET", "/unexpected?private=synthetic", "", false)
			if err != nil {
				return err
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusNotFound {
				return errAssertion
			}
		default:
			return errAssertion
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
		case errors.Is(err, errAssertion):
			os.Exit(15)
		default:
			os.Exit(1)
		}
	}
}
