package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/tests/simulator"
)

func runBrokerAction(action string) error {
	switch action {
	case "broker-fixtures":
		return runBrokerFixtures()
	case "broker-sim":
		return runBrokerSimulator()
	case "broker-probe":
		return runBrokerProbe()
	default:
		return errAssertion
	}
}

func runBrokerFixtures() error {
	const uid, gid = 10001, 10001
	now := time.Now().Truncate(time.Second)

	mkCA := func(cn string) (*x509.Certificate, *ecdsa.PrivateKey, []byte, error) {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, nil, nil, err
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(48 * time.Hour),
			KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
		if err != nil {
			return nil, nil, nil, err
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, nil, nil, err
		}
		return cert, k, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
	}
	mkLeaf := func(ca *x509.Certificate, caKey *ecdsa.PrivateKey, serial int64, ekus []x509.ExtKeyUsage, dns []string) ([]byte, []byte, string, error) {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, nil, "", err
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "leaf"},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: ekus, DNSNames: dns,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &k.PublicKey, caKey)
		if err != nil {
			return nil, nil, "", err
		}
		parsed, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, nil, "", err
		}
		kDER, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			return nil, nil, "", err
		}
		spki := sha256.Sum256(parsed.RawSubjectPublicKeyInfo)
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
			pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kDER}),
			hex.EncodeToString(spki[:]), nil
	}

	pubCA, pubCAKey, pubCAPEM, err := mkCA("dmz-pub-ca")
	if err != nil {
		return err
	}
	mtlsCA, mtlsCAKey, mtlsCAPEM, err := mkCA("internal-mtls-ca")
	if err != nil {
		return err
	}
	haCA, haCAKey, haCAPEM, err := mkCA("home-ha-ca")
	if err != nil {
		return err
	}

	pubCert, pubKey, _, err := mkLeaf(pubCA, pubCAKey, 10, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, []string{"adapter.test"})
	if err != nil {
		return err
	}
	brkCert, brkKey, _, err := mkLeaf(mtlsCA, mtlsCAKey, 20, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, []string{"broker.internal"})
	if err != nil {
		return err
	}
	cliCert1, cliKey1, spki1, err := mkLeaf(mtlsCA, mtlsCAKey, 30, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, []string{"adapter.internal"})
	if err != nil {
		return err
	}
	_, _, spki2, err := mkLeaf(mtlsCA, mtlsCAKey, 31, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, []string{"adapter.internal"})
	if err != nil {
		return err
	}
	haCert, haKey, _, err := mkLeaf(haCA, haCAKey, 40, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, []string{"ha-sim.home"})
	if err != nil {
		return err
	}

	wf := func(path string, data []byte, mode os.FileMode) error {
		if err := os.WriteFile(path, data, mode); err != nil {
			return err
		}
		if err := os.Chmod(path, mode); err != nil {
			return err
		}
		return os.Chown(path, uid, gid)
	}

	// HA Simulator, probe, Broker, and Adapter fixtures (written before chowning dirs to 10001).
	for _, item := range []struct {
		p string
		d []byte
		m os.FileMode
	}{
		{"/ha_sim/ha.crt", append(append([]byte(nil), haCert...), haCAPEM...), 0o644},
		{"/ha_sim/ha.key", haKey, 0o600},
		{"/ha_sim/ha_token", []byte("it-broker-ha-token\n"), 0o600},
		{"/probe/pub-ca.crt", pubCAPEM, 0o644},
		{"/probe/ha-ca.crt", haCAPEM, 0o644},
		{"/b_secrets/ha_token", []byte("it-broker-ha-token\n"), 0o600},
		{"/b_tls/broker.crt", append(append([]byte(nil), brkCert...), mtlsCAPEM...), 0o644},
		{"/b_tls/broker.key", brkKey, 0o600},
		{"/b_tls/client-ca.crt", mtlsCAPEM, 0o644},
		{"/b_tls/ha-ca.crt", haCAPEM, 0o644},
		{"/a_secrets/notify_token", []byte("it-notify-token\n"), 0o600},
		{"/a_secrets/oauth_client_secret", []byte("it-oauth-secret\n"), 0o600},
		{"/a_tls/fullchain.pem", append(append([]byte(nil), pubCert...), pubCAPEM...), 0o644},
		{"/a_tls/privkey.pem", pubKey, 0o600},
		{"/a_tls/broker-ca.crt", mtlsCAPEM, 0o644},
		{"/a_tls/adapter-client.crt", cliCert1, 0o644},
		{"/a_tls/adapter-client.key", cliKey1, 0o600},
	} {
		if err := wf(item.p, item.d, item.m); err != nil {
			return fmt.Errorf("write %s: %w", filepath.Base(item.p), err)
		}
	}

	brokerYAML := `listen: ":8443"
tls:
  cert_file: /run/tls/broker.crt
  key_file: /run/tls/broker.key
client_ca_file: /run/tls/client-ca.crt
allowed_client_dns: adapter.internal
state_dir: /var/lib/alisa-ha-broker
installation_dir: /var/lib/alisa-ha-broker-installation
home_assistant:
  url: https://ha-sim.home:8123
  installation_id: home-it-1
  token_file: /run/secrets/ha_token
  ca_file: /run/tls/ha-ca.crt
limits:
  action_start_per_min: 600
  stream_opens_per_min: 120
  check_per_min: 120
  dial_per_min: 600
  global_dial_per_min: 1200
  write_per_min: 120
  permit_ttl_ms: 100
devices:
  - id: living-climate
    type: sensor.climate
    name: Living Climate
    room: Living Room
    properties:
      temperature:
        primary:
          entity: sensor.living_temp
  - id: living-thermostat
    type: thermostat
    name: Living Thermostat
    room: Living Room
    entity: climate.living_thermostat
    min: 16
    max: 24
    step: 0.5
`
	adapterYAML := `listen: ":8443"
tls:
  cert_file: /run/tls/fullchain.pem
  key_file: /run/tls/privkey.pem
state_dir: /var/lib/alisa-ha-adapter
installation_dir: /var/lib/alisa-ha-installation
broker:
  url: https://broker.internal:8443
  ca_file: /run/tls/broker-ca.crt
  client_cert_file: /run/tls/adapter-client.crt
  client_key_file: /run/tls/adapter-client.key
yandex:
  skill_id: skill-it
  notify_token_file: /run/secrets/notify_token
  oauth_client_id: client-it
  oauth_client_secret_file: /run/secrets/oauth_client_secret
devices:
  - id: living-climate
    type: sensor.climate
    name: Living Climate
    room: Living Room
    properties:
      - temperature
  - id: living-thermostat
    type: thermostat
    name: Living Thermostat
    room: Living Room
`
	if err := wf("/b_config/broker.yaml", []byte(brokerYAML), 0o644); err != nil {
		return err
	}
	if err := wf("/a_config/adapter.yaml", []byte(adapterYAML), 0o644); err != nil {
		return err
	}
	for _, d := range []string{"/a_state", "/a_installation", "/b_state", "/b_installation"} {
		if err := os.Chmod(d, 0o700); err != nil {
			return err
		}
		if err := os.Chown(d, uid, gid); err != nil {
			return err
		}
	}
	for _, d := range []string{"/a_config", "/a_secrets", "/a_tls", "/b_config", "/b_secrets", "/b_tls", "/ha_sim", "/probe"} {
		if err := os.Chmod(d, 0o755); err != nil {
			return err
		}
		if err := os.Chown(d, uid, gid); err != nil {
			return err
		}
	}
	_, _ = fmt.Printf("SPKI1=%s\nSPKI2=%s\n", spki1, spki2)
	return nil
}

func runBrokerSimulator() error {
	tokenBytes, err := os.ReadFile("/ha-sim/ha_token")
	if err != nil {
		return err
	}
	token := strings.TrimSpace(string(tokenBytes))
	held := make(chan struct{})
	var posts atomic.Int64
	var curTemp atomic.Int64 // tenths of °C
	curTemp.Store(200)       // 20.0 °C

	climateJSON := func(tempTenths int64) string {
		return fmt.Sprintf(`{"entity_id":"climate.living_thermostat","state":"heat","attributes":{"temperature":%.1f,"min_temp":16,"max_temp":24,"target_temp_step":0.5,"supported_features":1,"hvac_modes":["off","heat"]},"last_changed":"2026-12-25T00:00:00+00:00","last_updated":"2026-12-25T00:00:00+00:00","context":{"id":"01J00000000000000000000000","parent_id":null,"user_id":null}}`, float64(tempTenths)/10.0)
	}
	tempSensorJSON := `{"entity_id":"sensor.living_temp","state":"21.5","attributes":{"unit_of_measurement":"°C","device_class":"temperature"},"last_changed":"2026-12-25T00:00:00+00:00","last_updated":"2026-12-25T00:00:00+00:00","context":{"id":"01J00000000000000000000000","parent_id":null,"user_id":null}}`

	rest := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/__test/held" && r.Method == http.MethodGet {
			select {
			case <-held:
				w.WriteHeader(http.StatusNoContent)
			case <-r.Context().Done():
			}
			return
		}
		if r.URL.Path == "/__test/posts" && r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"posts":%d}`, posts.Load())
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/config":
			_, _ = io.WriteString(w, `{"unit_system":{"temperature":"°C"}}`)
		case r.Method == http.MethodGet && r.URL.Path == "/api/states/sensor.living_temp":
			_, _ = io.WriteString(w, tempSensorJSON)
		case r.Method == http.MethodGet && r.URL.Path == "/api/states/climate.living_thermostat":
			_, _ = io.WriteString(w, climateJSON(curTemp.Load()))
		case r.Method == http.MethodPost && r.URL.Path == "/api/services/climate/set_temperature":
			var body struct {
				EntityID    string  `json:"entity_id"`
				Temperature float64 `json:"temperature"`
			}
			if json.NewDecoder(r.Body).Decode(&body) != nil || body.EntityID != "climate.living_thermostat" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			// The second write is held until the Broker closes its HA
			// request. No production service exposes this barrier.
			if posts.Add(1) == 2 && body.Temperature == 22 {
				close(held)
				select {
				case <-r.Context().Done():
				case <-time.After(5 * time.Second):
				}
				return
			}
			t := int64(body.Temperature * 10)
			curTemp.Store(t)
			_, _ = io.WriteString(w, "["+climateJSON(t)+"]")
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})

	ws := simulator.New(token, rest)
	initFrame := simulator.CompactAddFrame(map[string]map[string]any{
		"sensor.living_temp": {
			"s": "21.5",
			"a": map[string]any{"unit_of_measurement": "°C", "device_class": "temperature"},
		},
		"climate.living_thermostat": {
			"s": "heat",
			"a": map[string]any{
				"temperature":        20.0,
				"min_temp":           16.0,
				"max_temp":           24.0,
				"target_temp_step":   0.5,
				"supported_features": 1,
				"hvac_modes":         []string{"off", "heat"},
			},
		},
	})
	live := make(chan simulator.Frame)
	sessions := make([]simulator.Session, 12)
	for i := range sessions {
		sessions[i] = simulator.Session{Frames: []simulator.Frame{initFrame}, Live: live}
	}
	ws.Reset(sessions)

	cert, err := tls.LoadX509KeyPair("/ha-sim/ha.crt", "/ha-sim/ha.key")
	if err != nil {
		return err
	}
	srv := &http.Server{
		Addr:              ":8123",
		Handler:           ws,
		ReadHeaderTimeout: 5 * time.Second,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}},
	}
	return srv.ListenAndServeTLS("", "")
}

func runBrokerProbe() error {
	mode := os.Getenv("BROKER_PROBE_MODE")
	pubCAPEM, err := os.ReadFile("/probe/pub-ca.crt")
	if err != nil {
		return err
	}
	pubPool := x509.NewCertPool()
	if !pubPool.AppendCertsFromPEM(pubCAPEM) {
		return errAssertion
	}
	hc := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			TLSClientConfig:   &tls.Config{RootCAs: pubPool, ServerName: "adapter.test", MinVersion: tls.VersionTLS12},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	haCAPEM, err := os.ReadFile("/probe/ha-ca.crt")
	if err != nil {
		return err
	}
	haPool := x509.NewCertPool()
	if !haPool.AppendCertsFromPEM(haCAPEM) {
		return errAssertion
	}
	haHC := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			TLSClientConfig:   &tls.Config{RootCAs: haPool, ServerName: "ha-sim.home", MinVersion: tls.VersionTLS12},
		},
	}

	readPosts := func() (int, error) {
		resp, err := haHC.Get("https://ha-sim.home:8123/__test/posts")
		if err != nil {
			return -1, err
		}
		defer func() { _ = resp.Body.Close() }()
		var out struct {
			Posts int `json:"posts"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			return -1, err
		}
		return out.Posts, nil
	}

	switch mode {
	case "link":
		pin := strings.TrimSpace(os.Getenv("BROKER_PROBE_PIN"))
		authURL := "https://adapter.test:8443/oauth/authorize?client_id=client-it&response_type=code&redirect_uri=" +
			url.QueryEscape(redirect) + "&code_challenge_method=S256&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
		resp, err := hc.Get(authURL)
		if err != nil {
			return err
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return errAssertion
		}
		_, after, ok := strings.Cut(string(body), `name="csrf" value="`)
		if !ok {
			return errAssertion
		}
		csrf, _, _ := strings.Cut(after, `"`)
		form := url.Values{"csrf": {csrf}, "code": {pin}}
		postReq, _ := http.NewRequest(http.MethodPost, "https://adapter.test:8443/oauth/authorize", strings.NewReader(form.Encode()))
		postReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		for _, c := range resp.Cookies() {
			postReq.AddCookie(c)
		}
		postResp, err := hc.Do(postReq)
		if err != nil {
			return err
		}
		_ = postResp.Body.Close()
		if postResp.StatusCode != http.StatusSeeOther {
			return errAssertion
		}
		loc, err := url.Parse(postResp.Header.Get("Location"))
		if err != nil {
			return err
		}
		code := loc.Query().Get("code")
		tokForm := url.Values{
			"grant_type":    {"authorization_code"},
			"code":          {code},
			"redirect_uri":  {redirect},
			"code_verifier": {pkceVerifier},
			"client_id":     {"client-it"},
			"client_secret": {"it-oauth-secret"},
		}
		tokResp, err := hc.Post("https://adapter.test:8443/oauth/token", "application/x-www-form-urlencoded", strings.NewReader(tokForm.Encode()))
		if err != nil {
			return err
		}
		defer func() { _ = tokResp.Body.Close() }()
		if tokResp.StatusCode != http.StatusOK {
			return errAssertion
		}
		var tok struct {
			Access string `json:"access_token"`
		}
		if err := json.NewDecoder(tokResp.Body).Decode(&tok); err != nil || tok.Access == "" {
			return errAssertion
		}
		return os.WriteFile("/probe/access.token", []byte(tok.Access), 0o600)

	case "discovery":
		tokBytes, err := os.ReadFile("/probe/access.token")
		if err != nil {
			return err
		}
		access := strings.TrimSpace(string(tokBytes))
		dReq, _ := http.NewRequest(http.MethodGet, "https://adapter.test:8443/v1.0/user/devices", http.NoBody)
		dReq.Header.Set("Authorization", "Bearer "+access)
		dReq.Header.Set("X-Request-Id", "it-disc-1")
		dResp, err := hc.Do(dReq)
		if err != nil {
			return err
		}
		dBody, _ := io.ReadAll(dResp.Body)
		_ = dResp.Body.Close()
		if dResp.StatusCode != http.StatusOK || !strings.Contains(string(dBody), `"living-thermostat"`) {
			return errAssertion
		}
		return nil

	case "query":
		tokBytes, err := os.ReadFile("/probe/access.token")
		if err != nil {
			return err
		}
		access := strings.TrimSpace(string(tokBytes))
		qReq, _ := http.NewRequest(http.MethodPost, "https://adapter.test:8443/v1.0/user/devices/query",
			strings.NewReader(`{"devices":[{"id":"living-climate"},{"id":"living-thermostat"}]}`))
		qReq.Header.Set("Authorization", "Bearer "+access)
		qReq.Header.Set("X-Request-Id", "it-query-1")
		qReq.Header.Set("Content-Type", "application/json")
		qResp, err := hc.Do(qReq)
		if err != nil {
			return err
		}
		qBody, _ := io.ReadAll(qResp.Body)
		_ = qResp.Body.Close()
		if qResp.StatusCode != http.StatusOK || !strings.Contains(string(qBody), "21.5") {
			return errAssertion
		}
		return nil

	case "locked-action":
		tokBytes, err := os.ReadFile("/probe/access.token")
		if err != nil {
			return err
		}
		access := strings.TrimSpace(string(tokBytes))
		// Action BEFORE confirm-limits must return DEVICE_UNREACHABLE and 0 HA POSTs.
		aReq, _ := http.NewRequest(http.MethodPost, "https://adapter.test:8443/v1.0/user/devices/action",
			strings.NewReader(`{"payload":{"devices":[{"id":"living-thermostat","capabilities":[{"type":"devices.capabilities.range","state":{"instance":"temperature","value":21}}]}]}}`))
		aReq.Header.Set("Authorization", "Bearer "+access)
		aReq.Header.Set("X-Request-Id", "it-act-locked")
		aReq.Header.Set("Content-Type", "application/json")
		aResp, err := hc.Do(aReq)
		if err != nil {
			return err
		}
		aBody, _ := io.ReadAll(aResp.Body)
		_ = aResp.Body.Close()
		if aResp.StatusCode != http.StatusOK || !strings.Contains(string(aBody), `"DEVICE_UNREACHABLE"`) {
			return errAssertion
		}
		n, err := readPosts()
		if err != nil || n != 0 {
			return errAssertion
		}
		return nil

	case "confirmed-action-and-replay":
		tokBytes, err := os.ReadFile("/probe/access.token")
		if err != nil {
			return err
		}
		access := strings.TrimSpace(string(tokBytes))
		payload := `{"payload":{"devices":[{"id":"living-thermostat","capabilities":[{"type":"devices.capabilities.range","state":{"instance":"temperature","value":21.5}}]}]}}`
		for range 2 {
			req, _ := http.NewRequest(http.MethodPost, "https://adapter.test:8443/v1.0/user/devices/action", strings.NewReader(payload))
			req.Header.Set("Authorization", "Bearer "+access)
			req.Header.Set("X-Request-Id", "it-act-confirmed-1")
			req.Header.Set("Content-Type", "application/json")
			resp, err := hc.Do(req)
			if err != nil {
				return err
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"DONE"`) {
				return errAssertion
			}
		}
		n, err := readPosts()
		if err != nil || n != 1 {
			return errAssertion
		}
		return nil

	case "held-action":
		tok, err := os.ReadFile("/probe/access.token")
		if err != nil {
			return err
		}
		payload := `{"payload":{"devices":[{"id":"living-thermostat","capabilities":[{"type":"devices.capabilities.range","state":{"instance":"temperature","value":22}}]}]}}`
		req, err := http.NewRequest(http.MethodPost, "https://adapter.test:8443/v1.0/user/devices/action", strings.NewReader(payload))
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(tok)))
		req.Header.Set("X-Request-Id", "it-act-held")
		req.Header.Set("Content-Type", "application/json")
		done := make(chan bool, 1)
		go func() {
			resp, err := hc.Do(req)
			if err != nil {
				done <- false
				return
			}
			body, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			done <- err == nil && resp.StatusCode == http.StatusOK && strings.Contains(string(body), `"DEVICE_UNREACHABLE"`) && !strings.Contains(string(body), `"DONE"`)
		}()
		barrier, err := haHC.Get("https://ha-sim.home:8123/__test/held")
		if err != nil {
			return err
		}
		_ = barrier.Body.Close()
		if barrier.StatusCode != http.StatusNoContent {
			return errAssertion
		}
		fmt.Println("POST_HELD")
		if !<-done {
			return errAssertion
		}
		n, err := readPosts()
		if err != nil || n != 2 {
			return errAssertion
		}
		return nil

	case "expect-401":
		tokBytes, err := os.ReadFile("/probe/access.token")
		if err != nil {
			return err
		}
		access := strings.TrimSpace(string(tokBytes))
		req, _ := http.NewRequest(http.MethodGet, "https://adapter.test:8443/v1.0/user/devices", http.NoBody)
		req.Header.Set("Authorization", "Bearer "+access)
		req.Header.Set("X-Request-Id", "it-after-b28")
		resp, err := hc.Do(req)
		if err != nil {
			return err
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			return errAssertion
		}
		return nil

	default:
		return errAssertion
	}
}
