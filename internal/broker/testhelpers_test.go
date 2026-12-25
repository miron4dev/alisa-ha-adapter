//go:build unix

package broker

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/internal/storage"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock(t time.Time) *fakeClock {
	return &fakeClock{now: t}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

type testCA struct {
	cert    *x509.Certificate
	key     *ecdsa.PrivateKey
	pemData []byte
	digest  storage.Digest
}

func newTestCA(t *testing.T, cn string, now time.Time) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return &testCA{
		cert:    cert,
		key:     key,
		pemData: pemBytes,
		digest:  sha256.Sum256(der),
	}
}

type testCert struct {
	cert    *x509.Certificate
	key     *ecdsa.PrivateKey
	tlsCert tls.Certificate
	certPEM []byte
	keyPEM  []byte
	spki    storage.Digest
	spkiHex string
}

func (ca *testCA) issueCert(t *testing.T, opts struct {
	dns       []string
	ips       []net.IP
	ekus      []x509.ExtKeyUsage
	notBefore time.Time
	notAfter  time.Time
	reuseKey  *ecdsa.PrivateKey
	serial    int64
}) *testCert {
	t.Helper()
	key := opts.reuseKey
	if key == nil {
		var err error
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("generate leaf key: %v", err)
		}
	}
	serial := opts.serial
	if serial == 0 {
		serial = 2
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "test-leaf"},
		NotBefore:    opts.notBefore,
		NotAfter:     opts.notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  opts.ekus,
		DNSNames:     opts.dns,
		IPAddresses:  opts.ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse leaf cert: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal leaf key: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	tc, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("build tls keypair: %v", err)
	}
	spki := SPKIDigest(cert)
	return &testCert{
		cert:    cert,
		key:     key,
		tlsCert: tc,
		certPEM: certPEM,
		keyPEM:  keyPEM,
		spki:    spki,
		spkiHex: hex.EncodeToString(spki[:]),
	}
}

// reencodeECDSACertSignature re-encodes the ASN.1 ECDSA signature in cert.Raw
// without using the CA key (changing SHA-256(cert.Raw) while keeping signature
// verification and SPKI identical — reproduces Round 1 Finding #1).
func reencodeECDSACertSignature(t *testing.T, tc *testCert) tls.Certificate {
	t.Helper()
	type x509Raw struct {
		TBSCertificate     asn1.RawValue
		SignatureAlgorithm asn1.RawValue
		SignatureValue     asn1.BitString
	}
	var rawCert x509Raw
	if _, err := asn1.Unmarshal(tc.cert.Raw, &rawCert); err != nil {
		t.Fatalf("unmarshal cert ASN.1: %v", err)
	}
	// Negate S -> N - S (malleable ECDSA signature that still verifies under P-256!).
	type ecdsaSig struct {
		R, S *big.Int
	}
	var sig ecdsaSig
	if _, err := asn1.Unmarshal(rawCert.SignatureValue.Bytes, &sig); err != nil {
		t.Fatalf("unmarshal ecdsa sig: %v", err)
	}
	n := elliptic.P256().Params().N
	sig.S = new(big.Int).Sub(n, sig.S)
	newSigBytes, err := asn1.Marshal(sig)
	if err != nil {
		t.Fatalf("marshal mutated sig: %v", err)
	}
	rawCert.SignatureValue = asn1.BitString{Bytes: newSigBytes, BitLength: len(newSigBytes) * 8}
	mutDER, err := asn1.Marshal(rawCert)
	if err != nil {
		t.Fatalf("marshal mutated cert: %v", err)
	}
	if sha256.Sum256(mutDER) == sha256.Sum256(tc.cert.Raw) {
		t.Fatalf("expected different full-cert SHA-256 after signature re-encoding")
	}
	parsed, err := x509.ParseCertificate(mutDER)
	if err != nil {
		t.Fatalf("parse mutated cert: %v", err)
	}
	if SPKIDigest(parsed) != tc.spki {
		t.Fatalf("expected identical SPKI after signature re-encoding")
	}
	mutPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: mutDER})
	pair, err := tls.X509KeyPair(mutPEM, tc.keyPEM)
	if err != nil {
		t.Fatalf("mutated tls keypair: %v", err)
	}
	return pair
}

type brokerTestFiles struct {
	dir          string
	stateDir     string
	instDir      string
	runtimeDir   string
	configPath   string
	serverCert   string
	serverKey    string
	clientCAFile string
	haCAFile     string
	haTokenFile  string
	serverCA     *testCA
	clientCA     *testCA
	serverLeaf   *testCert
	clientLeaf   *testCert
}

func writePrivateFile(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("chmod %s: %v", path, err)
	}
}

func mkdirPrivate(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(path, 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", path, err)
	}
	if err := os.Chmod(path, 0o700); err != nil {
		t.Fatalf("chmod %s: %v", path, err)
	}
}

func newBrokerTestFiles(t *testing.T, haURL string, haCAPEM []byte, now time.Time) *brokerTestFiles {
	t.Helper()
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	instDir := filepath.Join(dir, "installation")
	// Use a short /tmp directory for Unix control.sock to stay under macOS's 104-byte sun_path limit.
	runtimeDir, err := os.MkdirTemp("/tmp", "ahb-*")
	if err != nil {
		t.Fatalf("mkdirtemp runtimeDir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(runtimeDir) })
	mkdirPrivate(t, stateDir)
	mkdirPrivate(t, instDir)
	mkdirPrivate(t, runtimeDir)

	serverCA := newTestCA(t, "broker-server-ca", now)
	clientCA := newTestCA(t, "broker-client-ca", now)
	serverLeaf := serverCA.issueCert(t, struct {
		dns       []string
		ips       []net.IP
		ekus      []x509.ExtKeyUsage
		notBefore time.Time
		notAfter  time.Time
		reuseKey  *ecdsa.PrivateKey
		serial    int64
	}{
		dns:       []string{"localhost", "broker.local"},
		ips:       []net.IP{net.ParseIP("127.0.0.1")},
		ekus:      []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		notBefore: now.Add(-time.Hour),
		notAfter:  now.Add(48 * time.Hour),
		serial:    10,
	})
	clientLeaf := clientCA.issueCert(t, struct {
		dns       []string
		ips       []net.IP
		ekus      []x509.ExtKeyUsage
		notBefore time.Time
		notAfter  time.Time
		reuseKey  *ecdsa.PrivateKey
		serial    int64
	}{
		dns:       []string{"adapter.broker.local"},
		ekus:      []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		notBefore: now.Add(-time.Hour),
		notAfter:  now.Add(24 * time.Hour),
		serial:    20,
	})

	serverCert := filepath.Join(dir, "broker.crt")
	serverKey := filepath.Join(dir, "broker.key")
	clientCAFile := filepath.Join(dir, "client-ca.crt")
	haCAFile := filepath.Join(dir, "ha-ca.crt")
	haTokenFile := filepath.Join(dir, "ha.token")

	serverChainPEM := append(append([]byte(nil), serverLeaf.certPEM...), serverCA.pemData...)
	writePrivateFile(t, serverCert, serverChainPEM, 0o644)
	writePrivateFile(t, serverKey, serverLeaf.keyPEM, 0o600)
	writePrivateFile(t, clientCAFile, clientCA.pemData, 0o644)
	if len(haCAPEM) == 0 {
		haCAPEM = serverCA.pemData
	}
	writePrivateFile(t, haCAFile, haCAPEM, 0o644)
	writePrivateFile(t, haTokenFile, []byte("test-ha-token-secret\n"), 0o600)

	if haURL == "" {
		haURL = "https://127.0.0.1:8123"
	}
	cfgYAML := fmt.Sprintf(`listen: "127.0.0.1:8443"
tls:
  cert_file: %q
  key_file: %q
client_ca_file: %q
allowed_client_dns: "adapter.broker.local"
state_dir: %q
installation_dir: %q
home_assistant:
  url: %q
  installation_id: "home-test-1"
  token_file: %q
  ca_file: %q
devices:
  - id: "living-climate"
    type: "sensor.climate"
    name: "Living Climate"
    room: "Living Room"
    properties:
      temperature:
        primary:
          entity: "sensor.living_temp"
      humidity:
        primary:
          entity: "sensor.living_humidity"
  - id: "living-thermostat"
    type: "thermostat"
    name: "Living Thermostat"
    room: "Living Room"
    entity: "climate.living_thermostat"
    min: 16
    max: 24
    step: 0.5
`, serverCert, serverKey, clientCAFile, stateDir, instDir, haURL, haTokenFile, haCAFile)

	cfgPath := filepath.Join(dir, "broker.yaml")
	writePrivateFile(t, cfgPath, []byte(cfgYAML), 0o644)

	return &brokerTestFiles{
		dir:          dir,
		stateDir:     stateDir,
		instDir:      instDir,
		runtimeDir:   runtimeDir,
		configPath:   cfgPath,
		serverCert:   serverCert,
		serverKey:    serverKey,
		clientCAFile: clientCAFile,
		haCAFile:     haCAFile,
		haTokenFile:  haTokenFile,
		serverCA:     serverCA,
		clientCA:     clientCA,
		serverLeaf:   serverLeaf,
		clientLeaf:   clientLeaf,
	}
}
