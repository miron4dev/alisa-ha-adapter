//go:build unix

package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func writeBrokerConfigFixtures(t *testing.T) (dir string, yamlStr string, clientKeyPath string, clientCertPath string, caPath string) {
	t.Helper()
	dir = t.TempDir()
	stateDir := filepath.Join(dir, "state")
	instDir := filepath.Join(dir, "installation")
	for _, d := range []string{stateDir, instDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(d, 0o700)
	}
	now := time.Now()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "broker-test-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	caCert, _ := x509.ParseCertificate(caDER)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	mkLeaf := func(serial int64, ekus []x509.ExtKeyUsage) ([]byte, []byte) {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: "leaf"},
			NotBefore:    now.Add(-time.Hour),
			NotAfter:     now.Add(24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  ekus,
			DNSNames:     []string{"adapter.broker.local"},
			IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		}
		der, _ := x509.CreateCertificate(rand.Reader, tmpl, caCert, &k.PublicKey, caKey)
		cPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		kDER, _ := x509.MarshalECPrivateKey(k)
		kPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kDER})
		return cPEM, kPEM
	}

	srvCert, srvKey := mkLeaf(2, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})
	cliCert, cliKey := mkLeaf(3, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth})

	srvCertPath := filepath.Join(dir, "srv.crt")
	srvKeyPath := filepath.Join(dir, "srv.key")
	caPath = filepath.Join(dir, "broker-ca.crt")
	clientCertPath = filepath.Join(dir, "client.crt")
	clientKeyPath = filepath.Join(dir, "client.key")
	notifyPath := filepath.Join(dir, "notify.token")
	oauthPath := filepath.Join(dir, "oauth.secret")

	_ = os.WriteFile(srvCertPath, append(srvCert, caPEM...), 0o644)
	_ = os.WriteFile(srvKeyPath, srvKey, 0o600)
	_ = os.Chmod(srvKeyPath, 0o600)
	_ = os.WriteFile(caPath, caPEM, 0o644)
	_ = os.WriteFile(clientCertPath, cliCert, 0o644)
	_ = os.WriteFile(clientKeyPath, cliKey, 0o600)
	_ = os.Chmod(clientKeyPath, 0o600)
	_ = os.WriteFile(notifyPath, []byte("notify-secret-token\n"), 0o600)
	_ = os.Chmod(notifyPath, 0o600)
	_ = os.WriteFile(oauthPath, []byte("oauth-client-secret\n"), 0o600)
	_ = os.Chmod(oauthPath, 0o600)

	yamlStr = fmt.Sprintf(`listen: "127.0.0.1:8443"
tls:
  cert_file: %q
  key_file: %q
state_dir: %q
installation_dir: %q
broker:
  url: "https://broker.internal:8443"
  ca_file: %q
  client_cert_file: %q
  client_key_file: %q
yandex:
  skill_id: "skill-1"
  notify_token_file: %q
  oauth_client_id: "client-1"
  oauth_client_secret_file: %q
devices:
  - id: "living-thermostat"
    type: "thermostat"
    name: "Living Thermostat"
    room: "Living Room"
  - id: "living-climate"
    type: "sensor.climate"
    name: "Living Climate"
    room: "Living Room"
    properties:
      - "temperature"
      - "humidity"
      - "co2_level"
`, srvCertPath, srvKeyPath, stateDir, instDir, caPath, clientCertPath, clientKeyPath, notifyPath, oauthPath)
	return dir, yamlStr, clientKeyPath, clientCertPath, caPath
}

func TestBrokerConfigModeLoadAndValidation(t *testing.T) {
	dir, raw, clientKeyPath, clientCertPath, _ := writeBrokerConfigFixtures(t)
	cfgPath := filepath.Join(dir, "adapter.yaml")
	_ = os.WriteFile(cfgPath, []byte(raw), 0o644)

	c, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load valid broker config: %v", err)
	}
	var public, client atomic.Pointer[tls.Certificate]
	if _, err := c.TLS.PublishServerCertificate(&public, &c.Broker.Certificate); !errors.Is(err, errSharedKey) || public.Load() != nil {
		t.Fatal("public reload reused client key")
	}
	if err := c.Broker.PublishClientCertificate(&client, &c.TLS.Certificate); !errors.Is(err, errSharedKey) || client.Load() != nil {
		t.Fatal("client reload reused server key")
	}
	if _, err := c.TLS.PublishServerCertificate(&public, &c.TLS.Certificate); err != nil {
		t.Fatal(err)
	}
	if err := c.Broker.PublishClientCertificate(&client, &c.Broker.Certificate); err != nil {
		t.Fatal(err)
	}
	if !c.UsesBroker() {
		t.Fatalf("expected UsesBroker() == true")
	}
	if c.Broker.URL != "https://broker.internal:8443" || c.Broker.Roots == nil {
		t.Fatalf("unexpected Broker config: url=%q roots=%v", c.Broker.URL, c.Broker.Roots != nil)
	}
	if c.HomeAssistant.Token != "" || c.HomeAssistant.URL != "" {
		t.Fatalf("expected zero HA fields in broker mode")
	}
	if c.Broker.String() != "[redacted]" || c.Broker.GoString() != "[redacted]" || c.Broker.LogValue().String() != "[redacted]" {
		t.Fatalf("Broker struct must redact String/GoString/LogValue")
	}
	if len(c.Devices) != 2 || len(c.Devices[1].LogicalProperties) != 3 {
		t.Fatalf("unexpected logical devices: %+v", c.Devices)
	}

	// Mutual exclusivity: setting both home_assistant and broker must fail.
	both := raw + "\nhome_assistant:\n  url: \"https://ha.local:8123\"\n  token_file: \"/tmp/t\"\n"
	if _, err := parse([]byte(both)); err == nil {
		t.Fatalf("expected mutual exclusivity error")
	}
	// Neither home_assistant nor broker must fail.
	neither := strings.Split(raw, "broker:")[0] + "yandex:\n" + strings.Split(raw, "yandex:\n")[1]
	if _, err := parse([]byte(neither)); err == nil {
		t.Fatalf("expected missing backend error")
	}
	// HA entity, limits, and selector mappings forbidden in broker mode.
	for _, bad := range []string{
		strings.Replace(raw, `room: "Living Room"`, "room: \"Living Room\"\n    entity: \"climate.living\"", 1),
		strings.Replace(raw, `room: "Living Room"`, "room: \"Living Room\"\n    min: 16\n    max: 24", 1),
		strings.Replace(raw, "    properties:\n      - \"temperature\"\n      - \"humidity\"\n      - \"co2_level\"", "    properties:\n      temperature:\n        primary:\n          entity: \"sensor.t\"", 1),
		strings.Replace(raw, `- "co2_level"`, `- "temperature"`, 1),
		strings.Replace(raw, `- "co2_level"`, `- "pressure"`, 1),
		strings.Replace(raw, "  client_key_file:", "  # omitted:", 1),
	} {
		if _, err := parse([]byte(bad)); err == nil {
			t.Fatalf("expected parse error for invalid broker config")
		}
	}

	// World-readable client key must fail Load.
	_ = os.Chmod(clientKeyPath, 0o644)
	if _, err := Load(cfgPath); err == nil {
		t.Fatalf("expected Load to reject 0644 client_key_file")
	}
	_ = os.Chmod(clientKeyPath, 0o600)

	// Client cert missing ExtKeyUsageClientAuth must fail Load.
	origCert, _ := os.ReadFile(clientCertPath)
	srvCertPath := filepath.Join(dir, "srv.crt")
	srvCertBytes, _ := os.ReadFile(srvCertPath)
	_ = os.WriteFile(clientCertPath, srvCertBytes, 0o644)
	if _, err := Load(cfgPath); err == nil {
		t.Fatalf("expected Load to reject client cert without clientAuth EKU")
	}
	_ = os.WriteFile(clientCertPath, origCert, 0o644)

	// Identical notify_token and oauth_client_secret must fail Load.
	notifyPath := filepath.Join(dir, "notify.token")
	oauthPath := filepath.Join(dir, "oauth.secret")
	origOAuth, _ := os.ReadFile(oauthPath)
	notifyBytes, _ := os.ReadFile(notifyPath)
	_ = os.WriteFile(oauthPath, notifyBytes, 0o600)
	if _, err := Load(cfgPath); err == nil {
		t.Fatalf("expected Load to reject identical Yandex secrets")
	}
	_ = os.WriteFile(oauthPath, origOAuth, 0o600)
}

func TestBrokerRejectsSharedPublicTLSKey(t *testing.T) {
	dir, raw, key, cert, ca := writeBrokerConfigFixtures(t)
	data, _ := os.ReadFile(cert)
	roots, _ := os.ReadFile(ca)
	writeFile(t, filepath.Join(dir, "srv.crt"), append(data, roots...))
	data, _ = os.ReadFile(key)
	writeFile(t, filepath.Join(dir, "srv.key"), data)
	path := filepath.Join(dir, "adapter.yaml")
	writeFile(t, path, []byte(raw))
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "distinct keys") {
		t.Fatalf("shared key: %v", err)
	}
}

func TestBrokerDeviceIDBound(t *testing.T) {
	_, raw, _, _, _ := writeBrokerConfigFixtures(t)
	for _, n := range []int{128, 129} {
		_, err := parse([]byte(strings.Replace(raw, "living-thermostat", strings.Repeat("a", n), 1)))
		if (err == nil) != (n == 128) {
			t.Errorf("id length %d: %v", n, err)
		}
	}
}
