package config

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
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

func TestServerChainThreeCertsAndKeyTypes(t *testing.T) {
	now := time.Now()
	rootTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Root CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	rootPub, rootKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, rootPub, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}

	interTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Intermediate CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	interPub, interKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	interDER, err := x509.CreateCertificate(rand.Reader, interTmpl, rootCert, interPub, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	interCert, err := x509.ParseCertificate(interDER)
	if err != nil {
		t.Fatal(err)
	}

	makeLeaf := func(pub crypto.PublicKey) []byte {
		t.Helper()
		leafTmpl := &x509.Certificate{
			SerialNumber: big.NewInt(3), DNSNames: []string{"test.example.org"},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			KeyUsage:    x509.KeyUsageDigitalSignature,
		}
		der, err := x509.CreateCertificate(rand.Reader, leafTmpl, interCert, pub, interKey)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	interPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: interDER})
	rootPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})

	// 3-cert chain ordering: valid [leaf, inter, root] vs reversed [leaf, root, inter] vs missing inter.
	edPub, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edPKCS8, err := x509.MarshalPKCS8PrivateKey(edKey)
	if err != nil {
		t.Fatal(err)
	}
	edKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: edPKCS8})
	leafPEM := makeLeaf(edPub)

	dir := t.TempDir()
	pair := TLS{CertFile: filepath.Join(dir, "chain.pem"), KeyFile: filepath.Join(dir, "key.pem")}
	writeFile(t, pair.KeyFile, edKeyPEM)

	writeFile(t, pair.CertFile, bytes.Join([][]byte{leafPEM, interPEM, rootPEM}, nil))
	if _, err := pair.LoadCertificate(); err != nil {
		t.Fatalf("3-cert chain rejected: %v", err)
	}
	writeFile(t, pair.CertFile, bytes.Join([][]byte{leafPEM, rootPEM, interPEM}, nil))
	if _, err := pair.LoadCertificate(); err == nil {
		t.Fatal("out-of-order 3-cert chain accepted")
	}
	writeFile(t, pair.CertFile, bytes.Join([][]byte{leafPEM, rootPEM}, nil))
	if _, err := pair.LoadCertificate(); err == nil {
		t.Fatal("broken chain missing intermediate accepted")
	}
	writeFile(t, pair.CertFile, leafPEM)
	if _, err := pair.LoadCertificate(); err == nil {
		t.Fatal("CA-signed single leaf missing intermediate accepted")
	}

	// RSA PRIVATE KEY (PKCS#1) and EC PRIVATE KEY (SEC1) blocks must be accepted;
	// encrypted/headered PEM key blocks must be rejected.
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, pair.CertFile, bytes.Join([][]byte{makeLeaf(&rsaKey.PublicKey), interPEM}, nil))
	writeFile(t, pair.KeyFile, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaKey)}))
	if _, err := pair.LoadCertificate(); err != nil {
		t.Fatalf("RSA PRIVATE KEY rejected: %v", err)
	}

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecDER, err := x509.MarshalECPrivateKey(ecKey)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, pair.CertFile, bytes.Join([][]byte{makeLeaf(&ecKey.PublicKey), interPEM}, nil))
	writeFile(t, pair.KeyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: ecDER}))
	if _, err := pair.LoadCertificate(); err != nil {
		t.Fatalf("EC PRIVATE KEY rejected: %v", err)
	}

	writeFile(t, pair.KeyFile, pem.EncodeToMemory(&pem.Block{
		Type:    "EC PRIVATE KEY",
		Headers: map[string]string{"Proc-Type": "4,ENCRYPTED"},
		Bytes:   ecDER,
	}))
	if _, err := pair.LoadCertificate(); err == nil {
		t.Fatal("encrypted/headered PEM key accepted")
	}

	// Client mTLS multi-cert chain ordering & leaf EKU/KeyUsage checks (regression for validClientChain).
	makeClientLeaf := func(pub crypto.PublicKey, ekus []x509.ExtKeyUsage, ku x509.KeyUsage, isCA bool) []byte {
		t.Helper()
		leafTmpl := &x509.Certificate{
			SerialNumber: big.NewInt(10), DNSNames: []string{"adapter.example.local"},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
			ExtKeyUsage: ekus, KeyUsage: ku, IsCA: isCA, BasicConstraintsValid: isCA,
		}
		der, err := x509.CreateCertificate(rand.Reader, leafTmpl, interCert, pub, interKey)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	clientLeafPEM := makeClientLeaf(edPub, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, x509.KeyUsageDigitalSignature, false)
	bpair := Broker{ClientCertFile: filepath.Join(dir, "client-chain.pem"), ClientKeyFile: filepath.Join(dir, "client-key.pem")}
	writeFile(t, bpair.ClientKeyFile, edKeyPEM)

	writeFile(t, bpair.ClientCertFile, bytes.Join([][]byte{clientLeafPEM, interPEM, rootPEM}, nil))
	if _, err := bpair.LoadClientCertificate(); err != nil {
		t.Fatalf("valid 3-cert client chain rejected: %v", err)
	}
	writeFile(t, bpair.ClientCertFile, bytes.Join([][]byte{clientLeafPEM, rootPEM, interPEM}, nil))
	if _, err := bpair.LoadClientCertificate(); err == nil {
		t.Fatal("out-of-order 3-cert client chain accepted")
	}
	writeFile(t, bpair.ClientCertFile, bytes.Join([][]byte{clientLeafPEM, rootPEM}, nil))
	if _, err := bpair.LoadClientCertificate(); err == nil {
		t.Fatal("broken client chain missing intermediate accepted")
	}
	// Leaf missing KeyUsageDigitalSignature or ExtKeyUsageClientAuth or marked IsCA must be rejected.
	writeFile(t, bpair.ClientCertFile, makeClientLeaf(edPub, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, x509.KeyUsageKeyEncipherment, false))
	if _, err := bpair.LoadClientCertificate(); err == nil {
		t.Fatal("client leaf without KeyUsageDigitalSignature accepted")
	}
	writeFile(t, bpair.ClientCertFile, makeClientLeaf(edPub, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, x509.KeyUsageDigitalSignature, false))
	if _, err := bpair.LoadClientCertificate(); err == nil {
		t.Fatal("client leaf without ExtKeyUsageClientAuth accepted")
	}
	writeFile(t, bpair.ClientCertFile, makeClientLeaf(edPub, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, x509.KeyUsageDigitalSignature, true))
	if _, err := bpair.LoadClientCertificate(); err == nil {
		t.Fatal("CA client leaf accepted")
	}
}
