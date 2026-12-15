// Package config validates the adapter's local inputs without network or state access.
package config

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

type Config struct {
	Listen          string
	TLS             TLS
	StateDir        string        `yaml:"state_dir"`
	InstallationDir string        `yaml:"installation_dir"`
	HomeAssistant   HomeAssistant `yaml:"home_assistant"`
	Yandex          Yandex
	Devices         []Device
}

type TLS struct {
	CertFile    string          `yaml:"cert_file"`
	KeyFile     string          `yaml:"key_file"`
	Certificate tls.Certificate `yaml:"-" json:"-"`
}

type HomeAssistant struct {
	URL       string         // Normalized origin including the effective port.
	TokenFile string         `yaml:"token_file"`
	CAFile    string         `yaml:"ca_file"`
	Token     Secret         `yaml:"-" json:"-"`
	Roots     *x509.CertPool `yaml:"-"` // nil uses system trust.
}

type Yandex struct {
	SkillID               string `yaml:"skill_id"`
	NotifyTokenFile       string `yaml:"notify_token_file"`
	OAuthClientID         string `yaml:"oauth_client_id"`
	OAuthClientSecretFile string `yaml:"oauth_client_secret_file"`
	NotifyToken           Secret `yaml:"-" json:"-"`
	OAuthClientSecret     Secret `yaml:"-" json:"-"`
}

type Secret string

// Redact the enclosing structs too. Recursive formatting of tls.Certificate
// can otherwise print the private key even when serialization tags omit it.
const redacted = "[redacted]"

func (Config) String() string       { return redacted }
func (Config) GoString() string     { return redacted }
func (Config) LogValue() slog.Value { return slog.StringValue(redacted) }
func (TLS) String() string          { return redacted }
func (TLS) GoString() string        { return redacted }
func (TLS) LogValue() slog.Value    { return slog.StringValue(redacted) }
func (Secret) String() string       { return redacted }
func (Secret) GoString() string     { return redacted }
func (Secret) LogValue() slog.Value { return slog.StringValue(redacted) }

var identifier = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]*$`)

func parse(data []byte) (*Config, error) {
	if !utf8.Valid(data) {
		return nil, errors.New("configuration must be UTF-8")
	}
	var doc yaml.Node
	dec := yaml.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&doc); err != nil {
		return nil, errors.New("empty or malformed YAML configuration")
	}
	if err := dec.Decode(&yaml.Node{}); err != io.EOF {
		return nil, errors.New("expected exactly one YAML document")
	}
	if err := checkNode(doc.Content[0], "config"); err != nil {
		return nil, err
	}

	// Decode into the schema only after rejecting YAML coercions and aliases.
	// Parser diagnostics may contain literal credentials or unknown key names.
	var c Config
	dec = yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		var typeErr *yaml.TypeError
		if errors.As(err, &typeErr) && len(typeErr.Errors) > 0 {
			if line, _, ok := strings.Cut(typeErr.Errors[0], ":"); ok && lineNumber.MatchString(line) {
				return nil, fmt.Errorf("YAML %s: unknown field or incorrect type", line)
			}
		}
		return nil, errors.New("unknown field or incorrect YAML type")
	}
	if !validListen(c.Listen) {
		return nil, errors.New("listen: expected host:port or :port")
	}
	if !filepath.IsAbs(c.StateDir) || !filepath.IsAbs(c.InstallationDir) {
		return nil, errors.New("state_dir and installation_dir must be absolute paths")
	}
	c.StateDir = filepath.Clean(c.StateDir)
	c.InstallationDir = filepath.Clean(c.InstallationDir)
	if within(c.StateDir, c.InstallationDir) || within(c.InstallationDir, c.StateDir) {
		return nil, errStorageOverlap
	}
	var err error
	c.HomeAssistant.URL, err = origin(c.HomeAssistant.URL)
	if err != nil {
		return nil, err
	}
	if !identifier.MatchString(c.Yandex.SkillID) {
		return nil, errors.New("yandex.skill_id: invalid or missing identifier")
	}
	if !identifier.MatchString(c.Yandex.OAuthClientID) {
		return nil, errors.New("yandex.oauth_client_id: invalid or missing identifier")
	}
	if err := validateDevices(c.Devices); err != nil {
		return nil, err
	}
	return &c, nil
}

func within(parent, child string) bool {
	rel, err := filepath.Rel(parent, child)
	return err == nil && filepath.IsLocal(rel)
}

var lineNumber = regexp.MustCompile(`^line [0-9]+$`)

// checkNode rejects implicit conversions (including YAML 1.1 octal numbers),
// nulls that silently zero optional fields, and merges before struct decoding.
func checkNode(n *yaml.Node, field string) error {
	if n.Anchor != "" || n.Kind == yaml.AliasNode || n.Style&yaml.TaggedStyle != 0 {
		return fmt.Errorf("YAML line %d: anchors, aliases and explicit tags are unsupported", n.Line)
	}
	switch n.Kind {
	case yaml.MappingNode:
		seen := make(map[string]bool)
		for i := 0; i < len(n.Content); i += 2 {
			k, v := n.Content[i], n.Content[i+1]
			if k.Kind != yaml.ScalarNode || k.Tag != "!!str" || k.Anchor != "" || k.Style&yaml.TaggedStyle != 0 {
				return fmt.Errorf("YAML line %d: expected a plain string key", k.Line)
			}
			if seen[k.Value] {
				return fmt.Errorf("YAML line %d: duplicate key", k.Line)
			}
			seen[k.Value] = true
			if err := checkNode(v, k.Value); err != nil {
				return err
			}
		}
	case yaml.SequenceNode:
		for _, item := range n.Content {
			if err := checkNode(item, field); err != nil {
				return err
			}
		}
	case yaml.ScalarNode:
		switch field {
		case "min", "max", "step":
			if (n.Tag != "!!int" && n.Tag != "!!float") || !decimal.MatchString(n.Value) {
				return fmt.Errorf("YAML line %d: %s requires a finite decimal", n.Line, field)
			}
		case "listen", "cert_file", "key_file", "state_dir", "installation_dir", "url", "token_file", "ca_file",
			"skill_id", "notify_token_file", "oauth_client_id", "oauth_client_secret_file",
			"id", "type", "name", "room", "entity", "attribute":
			if n.Tag != "!!str" || strings.TrimSpace(n.Value) == "" || strings.IndexFunc(n.Value, unicode.IsControl) >= 0 {
				return fmt.Errorf("YAML line %d: %s requires a nonempty single-line string", n.Line, field)
			}
		default:
			return fmt.Errorf("YAML line %d: unknown field or unexpected scalar", n.Line)
		}
	}
	return nil
}
