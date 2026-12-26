//go:build unix

package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"unicode"
	"unicode/utf8"
)

// Load reads the local inputs and checks directory identity without accessing
// stored records or contacting Home Assistant.
func Load(path string) (*Config, error) {
	data, err := readFile("configuration", path, false)
	if err != nil {
		return nil, err
	}
	c, err := parse(data)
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
	notify, oauth := c.Yandex.NotifyToken, c.Yandex.OAuthClientSecret
	if c.UsesBroker() {
		if notify == oauth {
			return nil, errors.New("yandex.notify_token_file and yandex.oauth_client_secret_file must contain distinct credentials")
		}
		c.Broker.Roots, err = readRootsField("broker.ca_file", c.Broker.CAFile)
		if err != nil {
			return nil, err
		}
		c.Broker.Certificate, err = c.Broker.LoadClientCertificate()
		if err != nil {
			return nil, err
		}
	} else {
		c.HomeAssistant.Token, err = readSecret("home_assistant.token_file", c.HomeAssistant.TokenFile)
		if err != nil {
			return nil, err
		}
		ha := c.HomeAssistant.Token
		if ha == notify || ha == oauth || notify == oauth {
			return nil, errors.New("home_assistant.token_file, yandex.notify_token_file and yandex.oauth_client_secret_file must contain distinct credentials")
		}
		if c.HomeAssistant.CAFile != "" {
			c.HomeAssistant.Roots, err = readRootsField("home_assistant.ca_file", c.HomeAssistant.CAFile)
			if err != nil {
				return nil, err
			}
		}
	}
	c.TLS.Certificate, err = c.TLS.LoadCertificate()
	if err != nil {
		return nil, err
	}
	if c.UsesBroker() {
		roles := &keyRoles{public: c.TLS.Certificate.Leaf.RawSubjectPublicKeyInfo, client: c.Broker.Certificate.Leaf.RawSubjectPublicKeyInfo}
		if bytes.Equal(roles.public, roles.client) {
			return nil, errSharedKey
		}
		c.TLS.roles = roles
		c.Broker.roles = roles
	}
	state, installation, err := c.OpenStorageDirs()
	if err != nil {
		return nil, err
	}
	_ = state.Close()
	_ = installation.Close()
	return c, nil
}

// Return field names only. OS and parser errors can include private paths or data.
// Open with O_NONBLOCK and inspect the opened descriptor via fstat to avoid
// blocking on FIFOs and eliminate the stat-then-open TOCTOU window.
func readFile(field, path string, private bool) ([]byte, error) {
	const limit = 1 << 20
	if path == "" {
		return nil, fmt.Errorf("%s is required", field)
	}
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0) //nolint:gosec // Config file paths come from operator configuration and are checked via fstat.
	if err != nil {
		return nil, fmt.Errorf("%s: cannot open file", field)
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: expected a readable regular file", field)
	}
	if private && info.Mode().Perm()&0o027 != 0 {
		return nil, fmt.Errorf("%s: private file must not be group-writable or world-accessible (mode 0600 or 0640)", field)
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || len(data) > limit {
		return nil, fmt.Errorf("%s: cannot read file or exceeds 1 MiB", field)
	}
	return data, nil
}

func readSecret(field, path string) (Secret, error) {
	data, err := readFile(field, path, true)
	if err != nil {
		return "", err
	}
	defer clear(data)
	value := strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r")
	if value == "" || !utf8.ValidString(value) || strings.ContainsFunc(value, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) {
		return "", fmt.Errorf("%s: expected a nonempty single credential without whitespace", field)
	}
	return Secret(value), nil
}
