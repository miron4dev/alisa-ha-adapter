package config

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// pem.Decode searches for a valid block. Require it to consume exactly the
// block at the start, even if a later block would decode successfully.
func nextPEM(data []byte) (*pem.Block, []byte) {
	const begin = "-----BEGIN "
	if !bytes.HasPrefix(data, []byte(begin)) {
		return nil, nil
	}
	block, rest := pem.Decode(data)
	if block == nil || len(block.Headers) != 0 || bytes.Count(data[:len(data)-len(rest)], []byte(begin)) != 1 {
		return nil, nil
	}
	return block, bytes.TrimSpace(rest)
}

func certificates(field string, data []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	data = bytes.TrimSpace(data)
	for {
		block, rest := nextPEM(data)
		if block == nil || block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("%s: expected only PEM certificate blocks", field)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%s: invalid certificate", field)
		}
		certs = append(certs, cert)
		if len(rest) == 0 {
			return certs, nil
		}
		data = rest
	}
}

func readRoots(path string) (*x509.CertPool, error) {
	return readRootsField("home_assistant.ca_file", path)
}

func readRootsField(field, path string) (*x509.CertPool, error) {
	return readRootsFieldAt(field, path, time.Now())
}

func readRootsFieldAt(field, path string, now time.Time) (*x509.CertPool, error) {
	data, err := readFile(field, path, false)
	if err != nil {
		return nil, err
	}
	certs, err := certificates(field, data)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	for _, cert := range certs {
		if !cert.IsCA || now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
			return nil, fmt.Errorf("%s: expected currently valid CA certificates", field)
		}
		pool.AddCert(cert)
	}
	return pool, nil
}

// LoadRoots reads and validates the Broker CA bundle at the given timestamp.
func (b Broker) LoadRoots(now time.Time) (*x509.CertPool, error) {
	return readRootsFieldAt("broker.ca_file", b.CAFile, now)
}

// LoadClientCertificate validates the Adapter's mTLS client certificate and
// private key for authenticating to the private HA Broker.
func (b Broker) LoadClientCertificate() (tls.Certificate, error) {
	cert, err := readFile("broker.client_cert_file", b.ClientCertFile, false)
	if err != nil {
		return tls.Certificate{}, err
	}
	chain, err := certificates("broker.client_cert_file", cert)
	if err != nil {
		return tls.Certificate{}, err
	}
	if !validClientChain(chain) {
		return tls.Certificate{}, errors.New("broker.client_cert_file: expected a currently valid clientAuth certificate")
	}
	key, err := readFile("broker.client_key_file", b.ClientKeyFile, true)
	if err != nil {
		return tls.Certificate{}, err
	}
	defer clear(key)
	block, rest := nextPEM(bytes.TrimSpace(key))
	if block == nil || len(rest) != 0 || (block.Type != "PRIVATE KEY" && block.Type != "RSA PRIVATE KEY" && block.Type != "EC PRIVATE KEY") {
		return tls.Certificate{}, errors.New("broker.client_key_file: expected one unencrypted PEM private key")
	}
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return tls.Certificate{}, errors.New("broker.client_cert_file and broker.client_key_file must form a matching PEM pair")
	}
	pair.Leaf = chain[0]
	return pair, nil
}

func validClientChain(chain []*x509.Certificate) bool {
	leaf := chain[0]
	now := time.Now()
	if leaf.IsCA || now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return false
	}
	if leaf.KeyUsage != 0 && leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return false
	}
	if !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageClientAuth) {
		return false
	}
	if len(chain) == 1 {
		return true
	}
	opts := x509.VerifyOptions{
		Roots: x509.NewCertPool(), Intermediates: x509.NewCertPool(),
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	opts.Roots.AddCert(chain[len(chain)-1])
	for i := 1; i < len(chain)-1; i++ {
		opts.Intermediates.AddCert(chain[i])
	}
	verified, err := leaf.Verify(opts)
	if err != nil {
		return false
	}
	for _, path := range verified {
		if slices.EqualFunc(path, chain, (*x509.Certificate).Equal) {
			return true
		}
	}
	return false
}

// LoadCertificate validates both the initial files and proposed replacements.
func (t TLS) LoadCertificate() (tls.Certificate, error) {
	cert, err := readFile("tls.cert_file", t.CertFile, false)
	if err != nil {
		return tls.Certificate{}, err
	}
	chain, err := certificates("tls.cert_file", cert)
	if err != nil {
		return tls.Certificate{}, err
	}
	if !validServerChain(chain) {
		return tls.Certificate{}, errors.New("tls.cert_file: expected a currently valid server certificate followed by its issuers in order")
	}
	key, err := readFile("tls.key_file", t.KeyFile, true)
	if err != nil {
		return tls.Certificate{}, err
	}
	defer clear(key)
	block, rest := nextPEM(bytes.TrimSpace(key))
	if block == nil || len(rest) != 0 || (block.Type != "PRIVATE KEY" && block.Type != "RSA PRIVATE KEY" && block.Type != "EC PRIVATE KEY") {
		return tls.Certificate{}, errors.New("tls.key_file: expected one unencrypted PEM private key")
	}
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return tls.Certificate{}, errors.New("tls.cert_file and tls.key_file must form a matching PEM pair")
	}
	pair.Leaf = chain[0]
	return pair, nil
}

func validServerChain(chain []*x509.Certificate) bool {
	leaf := chain[0]
	if leaf.IsCA || leaf.KeyUsage != 0 && leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return false
	}
	if len(chain) == 1 {
		// Reject a CA-issued leaf mounted without its intermediate chain.
		// Self-signed server certificates remain allowed for local tests.
		if !bytes.Equal(leaf.RawIssuer, leaf.RawSubject) ||
			leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature) != nil {
			return false
		}
	}

	// Check the supplied path up to its last certificate. A fullchain may
	// omit the public root. This local check makes no public trust decision.
	opts := x509.VerifyOptions{
		Roots: x509.NewCertPool(), Intermediates: x509.NewCertPool(),
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	opts.Roots.AddCert(chain[len(chain)-1])
	for i := 1; i < len(chain)-1; i++ {
		opts.Intermediates.AddCert(chain[i])
	}
	verified, err := leaf.Verify(opts)
	if err != nil {
		return false
	}
	for _, path := range verified {
		if slices.EqualFunc(path, chain, (*x509.Certificate).Equal) {
			return true
		}
	}
	return false
}

// keyRoles is shared by the independent TLS reloaders in Broker mode.
// Serialize the key comparison and publication, keeping file I/O outside.
type keyRoles struct {
	mu             sync.Mutex
	public, client []byte
}

var errSharedKey = errors.New("broker.client_cert_file and tls.cert_file must use distinct keys")

// PublishServerCertificate swaps a validated public pair unless its key is
// already used for Broker authentication.
func (t TLS) PublishServerCertificate(dst *atomic.Pointer[tls.Certificate], pair *tls.Certificate) (*tls.Certificate, error) {
	if r := t.roles; r != nil {
		r.mu.Lock()
		defer r.mu.Unlock()
		if bytes.Equal(pair.Leaf.RawSubjectPublicKeyInfo, r.client) {
			return nil, errSharedKey
		}
		r.public = pair.Leaf.RawSubjectPublicKeyInfo
	}
	return dst.Swap(pair), nil
}

// PublishClientCertificate publishes a validated client pair while preserving key separation.
func (b Broker) PublishClientCertificate(dst *atomic.Pointer[tls.Certificate], pair *tls.Certificate) error {
	if r := b.roles; r != nil {
		r.mu.Lock()
		defer r.mu.Unlock()
		if bytes.Equal(pair.Leaf.RawSubjectPublicKeyInfo, r.public) {
			return errSharedKey
		}
		r.client = pair.Leaf.RawSubjectPublicKeyInfo
	}
	dst.Store(pair)
	return nil
}
