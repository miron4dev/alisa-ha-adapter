package config

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Load reads one local configuration and its credentials. It neither contacts
// Home Assistant nor opens the persistent stores.
func Load(path string) (*Config, error) {
	data, err := readFile("configuration", path)
	if err != nil {
		return nil, err
	}
	c, err := parse(data)
	if err != nil {
		return nil, err
	}

	c.HomeAssistant.Token, err = readSecret("home_assistant.token_file", c.HomeAssistant.TokenFile)
	if err != nil {
		return nil, err
	}
	c.Yandex.NotifyToken, err = readSecret("yandex.notify_token_file", c.Yandex.NotifyTokenFile)
	if err != nil {
		return nil, err
	}
	c.Yandex.OAuthClientSecret, err = readSecret("yandex.oauth_client_secret_file", c.Yandex.OAuthClientSecretFile)
	if err != nil {
		return nil, err
	}

	if c.HomeAssistant.CAFile != "" {
		c.HomeAssistant.Roots, err = readRoots(c.HomeAssistant.CAFile)
		if err != nil {
			return nil, err
		}
	}
	c.TLS.Certificate, err = c.TLS.LoadCertificate()
	if err != nil {
		return nil, err
	}
	return c, nil
}

// Return field names only. OS and parser errors can include private paths or data.
func readFile(field, path string) ([]byte, error) {
	const limit = 1 << 20
	if path == "" {
		return nil, fmt.Errorf("%s is required", field)
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: expected a readable regular file", field)
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("%s: cannot open file", field)
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || len(data) > limit {
		return nil, fmt.Errorf("%s: cannot read file or exceeds 1 MiB", field)
	}
	return data, nil
}

func readSecret(field, path string) (Secret, error) {
	data, err := readFile(field, path)
	if err != nil {
		return "", err
	}
	value := strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r")
	if value == "" || !utf8.ValidString(value) || strings.ContainsFunc(value, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) {
		return "", fmt.Errorf("%s: expected a nonempty single credential without whitespace", field)
	}
	return Secret(value), nil
}

func readRoots(path string) (*x509.CertPool, error) {
	data, err := readFile("home_assistant.ca_file", path)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	data = bytes.TrimSpace(data)
	now := time.Now()
	invalid := errors.New("home_assistant.ca_file: expected currently valid PEM CA certificates")
	for {
		block, rest := pem.Decode(data)
		if block == nil || block.Type != "CERTIFICATE" || !bytes.HasPrefix(data, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, invalid
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !cert.IsCA || now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
			return nil, invalid
		}
		pool.AddCert(cert)
		data = bytes.TrimSpace(rest)
		if len(data) == 0 {
			return pool, nil
		}
	}
}

// LoadCertificate also supports checking replacement files before a TLS reload.
func (t TLS) LoadCertificate() (tls.Certificate, error) {
	cert, err := readFile("tls.cert_file", t.CertFile)
	if err != nil {
		return tls.Certificate{}, err
	}
	key, err := readFile("tls.key_file", t.KeyFile)
	if err != nil {
		return tls.Certificate{}, err
	}
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return tls.Certificate{}, errors.New("tls.cert_file and tls.key_file must form a matching PEM pair")
	}
	now := time.Now()
	var child *x509.Certificate
	for _, der := range pair.Certificate {
		parsed, err := x509.ParseCertificate(der)
		if err != nil || now.Before(parsed.NotBefore) || now.After(parsed.NotAfter) {
			return tls.Certificate{}, errors.New("tls.cert_file: certificate chain is invalid or outside its validity period")
		}
		if child != nil && child.CheckSignatureFrom(parsed) != nil {
			return tls.Certificate{}, errors.New("tls.cert_file: expected the leaf followed by its issuing certificates in order")
		}
		child = parsed
	}
	return pair, nil
}
