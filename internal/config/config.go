package config

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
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

// Config holds the validated local adapter configuration and loaded credentials.
type Config struct {
	Listen          string
	TLS             TLS
	StateDir        string        `yaml:"state_dir"`
	InstallationDir string        `yaml:"installation_dir"`
	HomeAssistant   HomeAssistant `yaml:"home_assistant"`
	Broker          Broker        `yaml:"broker"`
	Yandex          Yandex
	Devices         []Device
}

// UsesBroker reports whether this adapter is configured for private HA Broker
// mode instead of direct Home Assistant mode.
func (c *Config) UsesBroker() bool {
	return c != nil && c.Broker.URL != ""
}

// Broker holds the private HA Broker mTLS client configuration (ADR-0007).
type Broker struct {
	roles          *keyRoles
	URL            string          `yaml:"url"`
	CAFile         string          `yaml:"ca_file"`
	ClientCertFile string          `yaml:"client_cert_file"`
	ClientKeyFile  string          `yaml:"client_key_file"`
	Roots          *x509.CertPool  `yaml:"-" json:"-"`
	Certificate    tls.Certificate `yaml:"-" json:"-"`
}

// TLS holds the public HTTPS server certificate paths and loaded key pair.
type TLS struct {
	roles       *keyRoles
	CertFile    string          `yaml:"cert_file"`
	KeyFile     string          `yaml:"key_file"`
	Certificate tls.Certificate `yaml:"-" json:"-"`
}

// HomeAssistant holds the scoped Home Assistant origin, trust roots, and bearer token.
type HomeAssistant struct {
	URL       string         // Normalized origin including the effective port.
	TokenFile string         `yaml:"token_file"`
	CAFile    string         `yaml:"ca_file"`
	Token     Secret         `yaml:"-" json:"-"`
	Roots     *x509.CertPool `yaml:"-" json:"-"` // nil uses system trust.
}

// Yandex holds Yandex Smart Home skill identifiers and loaded OAuth/callback secrets.
type Yandex struct {
	SkillID               string `yaml:"skill_id"`
	NotifyTokenFile       string `yaml:"notify_token_file"`
	OAuthClientID         string `yaml:"oauth_client_id"`
	OAuthClientSecretFile string `yaml:"oauth_client_secret_file"`
	NotifyToken           Secret `yaml:"-" json:"-"`
	OAuthClientSecret     Secret `yaml:"-" json:"-"`
}

// Secret is a loaded credential string that redacts itself in fmt, slog, text, and JSON output.
type Secret string

// Redact the enclosing structs too. Recursive formatting of tls.Certificate
// can otherwise print the private key even when serialization tags omit it.
const redacted = "[redacted]"

// String redacts Config values.
func (Config) String() string { return redacted }

// GoString redacts Config values.
func (Config) GoString() string { return redacted }

// LogValue redacts Config values in structured logs.
func (Config) LogValue() slog.Value { return slog.StringValue(redacted) }

// String redacts TLS values.
func (TLS) String() string { return redacted }

// GoString redacts TLS values.
func (TLS) GoString() string { return redacted }

// LogValue redacts TLS values in structured logs.
func (TLS) LogValue() slog.Value { return slog.StringValue(redacted) }

// String redacts HomeAssistant values.
func (HomeAssistant) String() string { return redacted }

// GoString redacts HomeAssistant values.
func (HomeAssistant) GoString() string { return redacted }

// LogValue redacts HomeAssistant values in structured logs.
func (HomeAssistant) LogValue() slog.Value { return slog.StringValue(redacted) }

// String redacts Broker values.
func (Broker) String() string { return redacted }

// GoString redacts Broker values.
func (Broker) GoString() string { return redacted }

// LogValue redacts Broker values in structured logs.
func (Broker) LogValue() slog.Value { return slog.StringValue(redacted) }

// String redacts Yandex values.
func (Yandex) String() string { return redacted }

// GoString redacts Yandex values.
func (Yandex) GoString() string { return redacted }

// LogValue redacts Yandex values in structured logs.
func (Yandex) LogValue() slog.Value { return slog.StringValue(redacted) }

// String redacts Secret values.
func (Secret) String() string { return redacted }

// GoString redacts Secret values.
func (Secret) GoString() string { return redacted }

// LogValue redacts Secret values in structured logs.
func (Secret) LogValue() slog.Value { return slog.StringValue(redacted) }

// MarshalText redacts Secret values during text encoding.
func (Secret) MarshalText() ([]byte, error) { return []byte(redacted), nil }

// MarshalJSON redacts Secret values during JSON encoding.
func (Secret) MarshalJSON() ([]byte, error) { return []byte(`"` + redacted + `"`), nil }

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
	if err := dec.Decode(&yaml.Node{}); !errors.Is(err, io.EOF) {
		return nil, errors.New("expected exactly one YAML document")
	}
	if err := checkNode(doc.Content[0], "config"); err != nil {
		return nil, err
	}

	// Decode into the schema only after rejecting YAML coercions and aliases.
	// Parser diagnostics may contain literal credentials or unknown key names.
	type rawDevice struct {
		ID         string      `yaml:"id"`
		Type       string      `yaml:"type"`
		Name       string      `yaml:"name"`
		Room       string      `yaml:"room"`
		Entity     string      `yaml:"entity"`
		Min        json.Number `yaml:"min"`
		Max        json.Number `yaml:"max"`
		Step       json.Number `yaml:"step"`
		Properties yaml.Node   `yaml:"properties"`
	}
	type rawConfig struct {
		Listen          string        `yaml:"listen"`
		TLS             TLS           `yaml:"tls"`
		StateDir        string        `yaml:"state_dir"`
		InstallationDir string        `yaml:"installation_dir"`
		HomeAssistant   HomeAssistant `yaml:"home_assistant"`
		Broker          Broker        `yaml:"broker"`
		Yandex          Yandex        `yaml:"yandex"`
		Devices         []rawDevice   `yaml:"devices"`
	}
	var rc rawConfig
	dec = yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&rc); err != nil {
		var typeErr *yaml.TypeError
		if errors.As(err, &typeErr) && len(typeErr.Errors) > 0 {
			if line, _, ok := strings.Cut(typeErr.Errors[0], ":"); ok && lineNumber.MatchString(line) {
				return nil, fmt.Errorf("YAML %s: unknown field or incorrect type", line)
			}
		}
		return nil, errors.New("unknown field or incorrect YAML type")
	}
	c := Config{
		Listen:          rc.Listen,
		TLS:             rc.TLS,
		StateDir:        rc.StateDir,
		InstallationDir: rc.InstallationDir,
		HomeAssistant:   rc.HomeAssistant,
		Broker:          rc.Broker,
		Yandex:          rc.Yandex,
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
	hasHA := c.HomeAssistant.URL != "" || c.HomeAssistant.TokenFile != "" || c.HomeAssistant.CAFile != ""
	hasBroker := c.Broker.URL != "" || c.Broker.CAFile != "" || c.Broker.ClientCertFile != "" || c.Broker.ClientKeyFile != ""
	if hasHA && hasBroker {
		return nil, errors.New("home_assistant and broker are mutually exclusive")
	}
	if !hasHA && !hasBroker {
		return nil, errors.New("either home_assistant or broker configuration is required")
	}
	var err error
	if hasBroker {
		c.Broker.URL, err = c.Broker.Origin()
		if err != nil {
			return nil, err
		}
		if c.Broker.CAFile == "" || c.Broker.ClientCertFile == "" || c.Broker.ClientKeyFile == "" {
			return nil, errors.New("broker.ca_file, broker.client_cert_file and broker.client_key_file are required")
		}
	} else {
		c.HomeAssistant.URL, err = c.HomeAssistant.Origin()
		if err != nil {
			return nil, err
		}
	}
	if !identifier.MatchString(c.Yandex.SkillID) {
		return nil, errors.New("yandex.skill_id: invalid or missing identifier")
	}
	if !identifier.MatchString(c.Yandex.OAuthClientID) {
		return nil, errors.New("yandex.oauth_client_id: invalid or missing identifier")
	}
	c.Devices = make([]Device, len(rc.Devices))
	for i, rd := range rc.Devices {
		dev := Device{
			ID:     rd.ID,
			Type:   rd.Type,
			Name:   rd.Name,
			Room:   rd.Room,
			Entity: rd.Entity,
			Min:    rd.Min,
			Max:    rd.Max,
			Step:   rd.Step,
		}
		switch rd.Properties.Kind {
		case 0:
		case yaml.MappingNode:
			if hasBroker {
				return nil, fmt.Errorf("device %s: broker mode forbids HA selector mappings under properties", rd.ID)
			}
			var props map[string]Reading
			if err := rd.Properties.Decode(&props); err != nil {
				return nil, errors.New("unknown field or incorrect YAML type")
			}
			dev.Properties = props
		case yaml.SequenceNode:
			if !hasBroker {
				return nil, fmt.Errorf("device %s: properties sequence is only valid in broker mode", rd.ID)
			}
			var list []string
			if err := rd.Properties.Decode(&list); err != nil {
				return nil, errors.New("unknown field or incorrect YAML type")
			}
			dev.LogicalProperties = list
		default:
			return nil, errors.New("unknown field or incorrect YAML type")
		}
		c.Devices[i] = dev
	}
	if hasBroker {
		if err := validateBrokerDevices(c.Devices); err != nil {
			return nil, err
		}
	} else {
		if err := validateDevices(c.Devices); err != nil {
			return nil, err
		}
	}
	return &c, nil
}

func within(parent, child string) bool {
	rel, err := filepath.Rel(parent, child)
	return err == nil && filepath.IsLocal(rel)
}

var lineNumber = regexp.MustCompile(`^line [0-9]+$`)

func childPath(parent, key string) string {
	if parent == "config.devices[].properties" {
		return parent + ".*"
	}
	return parent + "." + key
}

// checkNode rejects implicit conversions (including YAML 1.1 octal numbers),
// nulls that silently zero optional fields, and merges before struct decoding.
func checkNode(n *yaml.Node, path string) error {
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
			if err := checkNode(v, childPath(path, k.Value)); err != nil {
				return err
			}
		}
	case yaml.SequenceNode:
		for _, item := range n.Content {
			if err := checkNode(item, path+"[]"); err != nil {
				return err
			}
		}
	case yaml.ScalarNode:
		switch path {
		case "config.devices[].min", "config.devices[].max", "config.devices[].step":
			if (n.Tag != "!!int" && n.Tag != "!!float") || !decimal.MatchString(n.Value) {
				return fmt.Errorf("YAML line %d: %s requires a finite decimal", n.Line, path)
			}
		case "config.listen", "config.state_dir", "config.installation_dir",
			"config.tls.cert_file", "config.tls.key_file",
			"config.home_assistant.url", "config.home_assistant.token_file", "config.home_assistant.ca_file",
			"config.broker.url", "config.broker.ca_file", "config.broker.client_cert_file", "config.broker.client_key_file",
			"config.yandex.skill_id", "config.yandex.notify_token_file",
			"config.yandex.oauth_client_id", "config.yandex.oauth_client_secret_file",
			"config.devices[].id", "config.devices[].type", "config.devices[].name",
			"config.devices[].room", "config.devices[].entity",
			"config.devices[].properties[]",
			"config.devices[].properties.*.primary.entity",
			"config.devices[].properties.*.primary.attribute",
			"config.devices[].properties.*.fallback.entity",
			"config.devices[].properties.*.fallback.attribute":
			if n.Tag != "!!str" || strings.TrimSpace(n.Value) == "" || strings.IndexFunc(n.Value, unicode.IsControl) >= 0 {
				return fmt.Errorf("YAML line %d: %s requires a nonempty single-line string", n.Line, path)
			}
		default:
			return fmt.Errorf("YAML line %d: unknown field or unexpected scalar", n.Line)
		}
	default:
		return fmt.Errorf("YAML line %d: unexpected YAML node", n.Line)
	}
	return nil
}
