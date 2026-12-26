//go:build unix

package broker

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/miron4dev/alisa-ha-adapter/internal/brokerproto"
	"github.com/miron4dev/alisa-ha-adapter/internal/config"
	"github.com/miron4dev/alisa-ha-adapter/internal/device"
	"github.com/miron4dev/alisa-ha-adapter/internal/storage"
	"go.yaml.in/yaml/v3"
)

const redacted = "[redacted]"

// Config holds the validated local HA Broker configuration and loaded secrets.
type Config struct {
	Listen           string          `yaml:"listen"`
	TLS              config.TLS      `yaml:"tls"`
	ClientCAFile     string          `yaml:"client_ca_file"`
	AllowedClientDNS string          `yaml:"allowed_client_dns"`
	StateDir         string          `yaml:"state_dir"`
	InstallationDir  string          `yaml:"installation_dir"`
	HomeAssistant    HA              `yaml:"home_assistant"`
	Limits           RateLimitConfig `yaml:"limits"`
	Devices          []config.Device `yaml:"devices"`

	ClientRoots   *x509.CertPool              `yaml:"-" json:"-"`
	ClientRootIDs map[storage.Digest]struct{} `yaml:"-" json:"-"`
}

// HA extends HomeAssistant credentials with the mandatory operator
// installation_id required to detect HA replacement behind an unchanged URL.
type HA struct {
	URL            string         `yaml:"url"`
	InstallationID string         `yaml:"installation_id"`
	TokenFile      string         `yaml:"token_file"`
	CAFile         string         `yaml:"ca_file"`
	Token          config.Secret  `yaml:"-" json:"-"`
	Roots          *x509.CertPool `yaml:"-" json:"-"`
}

// HomeAssistant converts HA to config.HomeAssistant for internal/homeassistant.
func (h HA) HomeAssistant() config.HomeAssistant {
	return config.HomeAssistant{
		URL:       h.URL,
		TokenFile: h.TokenFile,
		CAFile:    h.CAFile,
		Token:     h.Token,
		Roots:     h.Roots,
	}
}

// RateLimitConfig holds optional positive overrides for Broker rate limits.
type RateLimitConfig struct {
	ActionStartPerMin int `yaml:"action_start_per_min"`
	ActionStartBurst  int `yaml:"action_start_burst"`
	StreamOpensPerMin int `yaml:"stream_opens_per_min"`
	StreamOpensBurst  int `yaml:"stream_opens_burst"`
	CheckPerMin       int `yaml:"check_per_min"`
	CheckBurst        int `yaml:"check_burst"`
	DialPerMin        int `yaml:"dial_per_min"`
	DialBurst         int `yaml:"dial_burst"`
	GlobalDialPerMin  int `yaml:"global_dial_per_min"`
	GlobalDialBurst   int `yaml:"global_dial_burst"`
	WritePerMin       int `yaml:"write_per_min"`
	WriteBurst        int `yaml:"write_burst"`
	DailyWrites       int `yaml:"daily_writes"`
	PermitTTLMS       int `yaml:"permit_ttl_ms"`
}

func (r *RateLimitConfig) applyDefaults() error {
	set := func(dst *int, def, ceiling int, name string) error {
		if *dst == 0 {
			*dst = def
			return nil
		}
		if *dst < 1 || *dst > ceiling {
			return fmt.Errorf("limits.%s: expected integer in 1..%d", name, ceiling)
		}
		return nil
	}
	checks := []struct {
		dst     *int
		def     int
		ceiling int
		name    string
	}{
		{&r.ActionStartPerMin, 30, 600, "action_start_per_min"},
		{&r.ActionStartBurst, 8, 64, "action_start_burst"},
		{&r.StreamOpensPerMin, 6, 120, "stream_opens_per_min"},
		{&r.StreamOpensBurst, 2, 16, "stream_opens_burst"},
		{&r.CheckPerMin, 10, 120, "check_per_min"},
		{&r.CheckBurst, 2, 16, "check_burst"},
		{&r.DialPerMin, 20, 600, "dial_per_min"},
		{&r.DialBurst, 4, 64, "dial_burst"},
		{&r.GlobalDialPerMin, 30, 1200, "global_dial_per_min"},
		{&r.GlobalDialBurst, 16, 128, "global_dial_burst"},
		{&r.WritePerMin, 6, 120, "write_per_min"},
		{&r.WriteBurst, 2, 16, "write_burst"},
		{&r.DailyWrites, 100, 2000, "daily_writes"},
		{&r.PermitTTLMS, 100, int(brokerproto.MaxPermitTTL / time.Millisecond), "permit_ttl_ms"},
	}
	for _, c := range checks {
		if err := set(c.dst, c.def, c.ceiling, c.name); err != nil {
			return err
		}
	}
	return nil
}

// String redacts Broker Config values.
func (Config) String() string { return redacted }

// GoString redacts Broker Config values.
func (Config) GoString() string { return redacted }

// LogValue redacts Broker Config values in structured logs.
func (Config) LogValue() slog.Value { return slog.StringValue(redacted) }

// String redacts HA values.
func (HA) String() string { return redacted }

// GoString redacts HA values.
func (HA) GoString() string { return redacted }

// LogValue redacts HA values in structured logs.
func (HA) LogValue() slog.Value { return slog.StringValue(redacted) }

var (
	identRe    = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]*$`)
	decimalRe  = regexp.MustCompile(`^-?(0|[1-9][0-9]*)(\.[0-9]+)?$`)
	dnsLabelRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	lineNumRe  = regexp.MustCompile(`^line [0-9]+$`)
)

func validDNSName(name string) bool {
	if name == "" || len(name) > 253 || strings.Contains(name, "*") || strings.HasSuffix(name, ".") {
		return false
	}
	if net.ParseIP(name) != nil {
		return false
	}
	for label := range strings.SplitSeq(strings.ToLower(name), ".") {
		if !dnsLabelRe.MatchString(label) {
			return false
		}
	}
	return true
}

func validListenAddr(addr string) bool {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return false
	}
	return host == "" || net.ParseIP(host) != nil || validDNSName(host)
}

func pathWithin(parent, child string) bool {
	rel, err := filepath.Rel(parent, child)
	return err == nil && filepath.IsLocal(rel)
}

// ParseConfig strictly validates a Broker YAML configuration document without
// touching disk credentials or directories.
func ParseConfig(data []byte) (*Config, error) {
	if !utf8.Valid(data) {
		return nil, errors.New("broker configuration must be UTF-8")
	}
	var doc yaml.Node
	dec := yaml.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&doc); err != nil {
		return nil, errors.New("empty or malformed broker YAML configuration")
	}
	if err := dec.Decode(&yaml.Node{}); !errors.Is(err, io.EOF) {
		return nil, errors.New("expected exactly one YAML document")
	}
	if len(doc.Content) == 0 {
		return nil, errors.New("empty broker YAML configuration")
	}
	if err := checkBrokerNode(doc.Content[0], "config"); err != nil {
		return nil, err
	}

	var c Config
	dec = yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		var typeErr *yaml.TypeError
		if errors.As(err, &typeErr) && len(typeErr.Errors) > 0 {
			if line, _, ok := strings.Cut(typeErr.Errors[0], ":"); ok && lineNumRe.MatchString(line) {
				return nil, fmt.Errorf("YAML %s: unknown field or incorrect type", line)
			}
		}
		return nil, errors.New("unknown field or incorrect YAML type")
	}
	if !validListenAddr(c.Listen) {
		return nil, errors.New("listen: expected host:port or :port")
	}
	if c.ClientCAFile == "" {
		return nil, errors.New("client_ca_file is required")
	}
	c.AllowedClientDNS = strings.ToLower(strings.TrimSpace(c.AllowedClientDNS))
	if !validDNSName(c.AllowedClientDNS) {
		return nil, errors.New("allowed_client_dns: expected an exact non-wildcard DNS name")
	}
	if !filepath.IsAbs(c.StateDir) || !filepath.IsAbs(c.InstallationDir) {
		return nil, errors.New("state_dir and installation_dir must be absolute paths")
	}
	c.StateDir = filepath.Clean(c.StateDir)
	c.InstallationDir = filepath.Clean(c.InstallationDir)
	if pathWithin(c.StateDir, c.InstallationDir) || pathWithin(c.InstallationDir, c.StateDir) {
		return nil, errors.New("state_dir and installation_dir must be separate non-overlapping directories")
	}
	origin, err := c.HomeAssistant.HomeAssistant().Origin()
	if err != nil {
		return nil, err
	}
	c.HomeAssistant.URL = origin
	if !identRe.MatchString(c.HomeAssistant.InstallationID) {
		return nil, errors.New("home_assistant.installation_id: required non-empty identifier")
	}
	if err := c.Limits.applyDefaults(); err != nil {
		return nil, err
	}
	for _, d := range c.Devices {
		if len(d.ID) > config.MaxBrokerDeviceID {
			return nil, errors.New("broker device id is too long")
		}
	}
	if _, err := device.Compile(c.Devices); err != nil {
		return nil, err
	}
	return &c, nil
}

func brokerChildPath(parent, key string) string {
	if parent == "config.devices[].properties" {
		return parent + ".*"
	}
	return parent + "." + key
}

func checkBrokerNode(n *yaml.Node, path string) error {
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
			if err := checkBrokerNode(v, brokerChildPath(path, k.Value)); err != nil {
				return err
			}
		}
	case yaml.SequenceNode:
		for _, item := range n.Content {
			if err := checkBrokerNode(item, path+"[]"); err != nil {
				return err
			}
		}
	case yaml.ScalarNode:
		switch path {
		case "config.devices[].min", "config.devices[].max", "config.devices[].step":
			if (n.Tag != "!!int" && n.Tag != "!!float") || !decimalRe.MatchString(n.Value) {
				return fmt.Errorf("YAML line %d: %s requires a finite decimal", n.Line, path)
			}
		case "config.limits.action_start_per_min", "config.limits.action_start_burst",
			"config.limits.stream_opens_per_min", "config.limits.stream_opens_burst",
			"config.limits.check_per_min", "config.limits.check_burst",
			"config.limits.dial_per_min", "config.limits.dial_burst",
			"config.limits.global_dial_per_min", "config.limits.global_dial_burst",
			"config.limits.write_per_min", "config.limits.write_burst",
			"config.limits.daily_writes", "config.limits.permit_ttl_ms":
			if n.Tag != "!!int" {
				return fmt.Errorf("YAML line %d: %s requires a positive integer", n.Line, path)
			}
		case "config.listen", "config.state_dir", "config.installation_dir",
			"config.tls.cert_file", "config.tls.key_file",
			"config.client_ca_file", "config.allowed_client_dns",
			"config.home_assistant.url", "config.home_assistant.installation_id",
			"config.home_assistant.token_file", "config.home_assistant.ca_file",
			"config.devices[].id", "config.devices[].type", "config.devices[].name",
			"config.devices[].room", "config.devices[].entity",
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

// LoadConfig reads and validates Broker config, private credentials, server TLS,
// non-empty CA bundles, and paired storage directory permissions.
func LoadConfig(path string) (*Config, error) {
	data, err := readRegularFile("configuration", path, false)
	if err != nil {
		return nil, err
	}
	c, err := ParseConfig(data)
	if err != nil {
		return nil, err
	}
	c.HomeAssistant.Token, err = readBrokerSecret("home_assistant.token_file", c.HomeAssistant.TokenFile)
	if err != nil {
		return nil, err
	}
	if c.HomeAssistant.CAFile != "" {
		c.HomeAssistant.Roots, _, err = loadCABundle("home_assistant.ca_file", c.HomeAssistant.CAFile, time.Now())
		if err != nil {
			return nil, err
		}
	}
	c.ClientRoots, c.ClientRootIDs, err = loadCABundle("client_ca_file", c.ClientCAFile, time.Now())
	if err != nil {
		return nil, err
	}
	c.TLS.Certificate, err = c.TLS.LoadCertificate()
	if err != nil {
		return nil, err
	}
	state, inst, err := c.openStorageDirs()
	if err != nil {
		return nil, err
	}
	_ = state.Close()
	_ = inst.Close()
	return c, nil
}

func readRegularFile(field, path string, private bool) ([]byte, error) {
	const limit = 1 << 20
	if path == "" {
		return nil, fmt.Errorf("%s is required", field)
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0) //nolint:gosec // Operator config path verified via fstat.
	if err != nil {
		return nil, fmt.Errorf("%s: cannot open file", field)
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: expected a readable regular file", field)
	}
	if private && info.Mode().Perm()&0o027 != 0 {
		return nil, fmt.Errorf("%s: private file must not be group-writable or world-accessible (mode 0600 or 0640)", field)
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(data) > limit {
		return nil, fmt.Errorf("%s: cannot read file or exceeds 1 MiB", field)
	}
	return data, nil
}

func readBrokerSecret(field, path string) (config.Secret, error) {
	data, err := readRegularFile(field, path, true)
	if err != nil {
		return "", err
	}
	defer clear(data)
	value := strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r")
	if value == "" || !utf8.ValidString(value) || strings.ContainsFunc(value, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) {
		return "", fmt.Errorf("%s: expected a nonempty single credential without whitespace", field)
	}
	return config.Secret(value), nil
}

// loadCABundle strictly parses one or more currently valid CA certificates.
// Empty or invalid CA files are always rejected so callers never fall back to nil (system roots).
func loadCABundle(field, path string, now time.Time) (*x509.CertPool, map[storage.Digest]struct{}, error) {
	data, err := readRegularFile(field, path, false)
	if err != nil {
		return nil, nil, err
	}
	return parseCABundle(field, data, now)
}

func parseCABundle(field string, data []byte, now time.Time) (*x509.CertPool, map[storage.Digest]struct{}, error) {
	const begin = "-----BEGIN "
	data = bytes.TrimSpace(data)
	if len(data) == 0 {
		return nil, nil, fmt.Errorf("%s: CA bundle must contain at least one certificate", field)
	}
	pool := x509.NewCertPool()
	digests := make(map[storage.Digest]struct{})
	for len(data) > 0 {
		if !bytes.HasPrefix(data, []byte(begin)) {
			return nil, nil, fmt.Errorf("%s: expected only PEM certificate blocks", field)
		}
		block, rest := pem.Decode(data)
		if block == nil || len(block.Headers) != 0 || block.Type != "CERTIFICATE" || bytes.Count(data[:len(data)-len(rest)], []byte(begin)) != 1 {
			return nil, nil, fmt.Errorf("%s: expected only PEM certificate blocks", field)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: invalid certificate", field)
		}
		if !cert.IsCA || now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
			return nil, nil, fmt.Errorf("%s: expected currently valid CA certificates", field)
		}
		pool.AddCert(cert)
		digests[sha256.Sum256(cert.Raw)] = struct{}{}
		data = bytes.TrimSpace(rest)
	}
	if len(digests) == 0 {
		return nil, nil, fmt.Errorf("%s: CA bundle must contain at least one certificate", field)
	}
	return pool, digests, nil
}

func (c *Config) openStorageDirs() (*os.Root, *os.Root, error) {
	if c.StateDir == "" || c.InstallationDir == "" {
		return nil, nil, errors.New("state_dir and installation_dir are required")
	}
	state, stateInfo, err := openPrivateDir("state_dir", c.StateDir)
	if err != nil {
		return nil, nil, err
	}
	inst, instInfo, err := openPrivateDir("installation_dir", c.InstallationDir)
	if err != nil {
		_ = state.Close()
		return nil, nil, err
	}
	if os.SameFile(stateInfo, instInfo) {
		_ = state.Close()
		_ = inst.Close()
		return nil, nil, errors.New("state_dir and installation_dir must be separate directories")
	}
	return state, inst, nil
}

func openPrivateDir(field, path string) (*os.Root, os.FileInfo, error) {
	clean := filepath.Clean(path)
	if !filepath.IsAbs(clean) {
		return nil, nil, fmt.Errorf("%s must be an absolute path", field)
	}
	linfo, err := os.Lstat(clean)
	if err != nil || !linfo.IsDir() || linfo.Mode() != os.ModeDir|0o700 {
		return nil, nil, fmt.Errorf("%s must be an existing owner-only 0700 directory (not a symlink)", field)
	}
	stat, ok := linfo.Sys().(*syscall.Stat_t)
	if !ok || int(stat.Uid) != os.Geteuid() {
		return nil, nil, fmt.Errorf("%s must be owned by the running user", field)
	}
	if syscall.Access(clean, 2) != nil {
		return nil, nil, fmt.Errorf("%s must be writable", field)
	}
	root, err := os.OpenRoot(clean)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: cannot open directory", field)
	}
	f, err := root.Open(".")
	if err != nil {
		_ = root.Close()
		return nil, nil, fmt.Errorf("%s: cannot inspect directory", field)
	}
	finfo, err := f.Stat()
	_ = f.Close()
	if err != nil || !os.SameFile(linfo, finfo) || finfo.Mode() != os.ModeDir|0o700 {
		_ = root.Close()
		return nil, nil, fmt.Errorf("%s changed during startup check", field)
	}
	return root, finfo, nil
}
