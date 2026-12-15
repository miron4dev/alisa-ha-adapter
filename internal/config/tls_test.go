package config

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestStrictPEM(t *testing.T) {
	dir, doc := fixture(t, "studio")
	cfg, err := Load(writeFile(t, filepath.Join(dir, "input.yaml"), []byte(doc)))
	if err != nil {
		t.Fatal(err)
	}
	cert, err := os.ReadFile(cfg.TLS.CertFile)
	if err != nil {
		t.Fatal(err)
	}
	key, err := os.ReadFile(cfg.TLS.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := keyPair(t, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), true)
	bad := []byte("-----BEGIN CERTIFICATE-----\n!invalid!\n-----END CERTIFICATE-----\n")
	join := func(blocks ...[]byte) []byte { return bytes.Join(blocks, nil) }
	caPath := filepath.Join(dir, "ca.pem")
	for _, data := range [][]byte{join(bad, ca), join(ca, bad, ca), join(ca, []byte("junk")), join(ca, key)} {
		if _, err := readRoots(writeFile(t, caPath, data)); err == nil {
			t.Error("accepted a malformed CA bundle")
		}
	}
	second, _ := keyPair(t, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), true)
	if _, err := readRoots(writeFile(t, caPath, join(ca, []byte("\r\n"), second))); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name      string
		cert, key []byte
	}{
		{"malformed intermediate", join(cert, bad), key},
		{"bad first block", join(bad, cert), key},
		{"truncated first block", join([]byte("-----BEGIN CERTIFICATE-----\n"), cert), key},
		{"text before leaf", join([]byte("junk\n"), cert), key},
		{"trailing text", join(cert, []byte("junk")), key},
		{"unrelated block", join(cert, key), key},
		{"extra key", cert, join(key, key)},
		{"bad key prefix", cert, join(bad, key)},
		{"bad key suffix", cert, join(key, bad)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writeFile(t, cfg.TLS.CertFile, tc.cert)
			writeFile(t, cfg.TLS.KeyFile, tc.key)
			if _, err := cfg.TLS.LoadCertificate(); err == nil {
				t.Error("accepted malformed PEM replacement")
			}
		})
	}
}

// Exercise a real signed chain without installing any trust roots.
func TestServerCertificate(t *testing.T) {
	dir := t.TempDir()
	pair := TLS{CertFile: filepath.Join(dir, "chain.pem"), KeyFile: filepath.Join(dir, "key.pem")}
	now := time.Now()
	for _, tc := range []struct {
		name                   string
		leafUsage, issuerUsage x509.ExtKeyUsage
		keyUsage               x509.KeyUsage
		valid                  bool
	}{
		{"server", x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageAny, x509.KeyUsageDigitalSignature, true},
		{"client leaf", x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageAny, x509.KeyUsageDigitalSignature, false},
		{"client issuer", x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth, x509.KeyUsageDigitalSignature, false},
		{"no signing", x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageAny, x509.KeyUsageKeyEncipherment, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			issuer := &x509.Certificate{
				SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test issuer"},
				NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
				IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
				ExtKeyUsage: []x509.ExtKeyUsage{tc.issuerUsage},
			}
			leaf := &x509.Certificate{
				SerialNumber: big.NewInt(2), DNSNames: []string{"test.example.org"},
				NotBefore: issuer.NotBefore, NotAfter: issuer.NotAfter,
				ExtKeyUsage: []x509.ExtKeyUsage{tc.leafUsage}, KeyUsage: tc.keyUsage,
			}
			pub, signer, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			rootDER, err := x509.CreateCertificate(rand.Reader, issuer, issuer, pub, signer)
			if err != nil {
				t.Fatal(err)
			}
			pub, key, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			der, err := x509.CreateCertificate(rand.Reader, leaf, issuer, pub, signer)
			if err != nil {
				t.Fatal(err)
			}
			pk, err := x509.MarshalPKCS8PrivateKey(key)
			if err != nil {
				t.Fatal(err)
			}
			writeFile(t, pair.KeyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}))
			chain := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
			chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})...)
			writeFile(t, pair.CertFile, chain)
			if _, err := pair.LoadCertificate(); (err == nil) != tc.valid {
				t.Errorf("want valid=%v, got %v", tc.valid, err)
			}
		})
	}
}
