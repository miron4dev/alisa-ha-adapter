package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	_ "embed"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

//go:embed adapter.yaml
var config []byte

// The CA key stays in memory. Only the server gets its leaf key.
func issue(name, host string) error {
	now := time.Now()
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name + " test root"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(24 * time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2), DNSNames: []string{host},
		NotBefore: ca.NotBefore, NotAfter: ca.NotAfter,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if name == "expired" {
		leaf.NotBefore = now.Add(-2 * time.Hour)
		leaf.NotAfter = now.Add(-time.Hour)
	}
	if name == "rotated" {
		leaf.SerialNumber = big.NewInt(3)
		leaf.NotAfter = now.Add(12 * time.Hour)
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		return err
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		return err
	}
	root := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})
	chain := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), root...)
	key := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile("/roots/"+name+".pem", root, 0600); err != nil {
		return err
	}
	if name == "rotated" || name == "expired" {
		if err := os.WriteFile("/offline/"+name+".key", key, 0600); err != nil {
			return err
		}
		return os.WriteFile("/offline/"+name+".pem", chain, 0600)
	}
	if name == "adapter" {
		if err := os.WriteFile("/tls/privkey.pem", key, 0600); err != nil {
			return err
		}
		return os.WriteFile("/tls/fullchain.pem", chain, 0600)
	}
	if name != "ha-rest" {
		if err := os.WriteFile("/tls/"+name+"-ca.pem", root, 0600); err != nil {
			return err
		}
	}
	if name == "ha" {
		if err := os.WriteFile("/ha/key.pem", key, 0600); err != nil {
			return err
		}
		return os.WriteFile("/ha/chain.pem", chain, 0600)
	}
	// WireMock needs PKCS#12. Convert on the offline container's tmpfs with its
	// default store password. Only that mock receives the resulting volume.
	if err := os.WriteFile("/tmp/key.pem", key, 0600); err != nil {
		return err
	}
	if err := os.WriteFile("/tmp/chain.pem", chain, 0600); err != nil {
		return err
	}
	return exec.Command("openssl", "pkcs12", "-export", "-inkey", "/tmp/key.pem", "-in", "/tmp/chain.pem",
		"-out", "/"+name+"/server.p12", "-passout", "pass:password").Run()
}

func fixtures() error {
	for name, host := range map[string]string{"adapter": "adapter", "expired": "adapter", "rotated": "adapter", "ha": ha, "ha-rest": "ha-rest", "dialogs": dialogs} {
		if err := issue(name, host); err != nil {
			return err
		}
	}
	for _, name := range []string{"ha_token", "notify_token", "oauth_client_secret"} {
		value := []byte("mir38-" + name + "-" + rand.Text())
		if name == "ha_token" {
			if err := os.WriteFile("/roots/ha_token", value, 0600); err != nil {
				return err
			}
		}
		if name == "oauth_client_secret" {
			if err := os.WriteFile("/tokens/client", value, 0600); err != nil {
				return err
			}
		}
		if err := os.WriteFile("/secrets/"+name, value, 0600); err != nil {
			return err
		}
	}
	if err := os.WriteFile("/config/adapter.yaml", config, 0600); err != nil {
		return err
	}
	for _, dir := range []string{"/tokens", "/offline", "/config", "/secrets", "/tls", "/roots", "/state", "/installation", "/ha", "/ha-rest", "/control", "/dialogs"} {
		if err := os.Chmod(dir, 0700); err != nil {
			return err
		}
		files, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		for _, file := range files {
			if err := os.Chown(filepath.Join(dir, file.Name()), 10001, 10001); err != nil {
				return err
			}
		}
		if err := os.Chown(dir, 10001, 10001); err != nil {
			return err
		}
	}
	return nil
}
