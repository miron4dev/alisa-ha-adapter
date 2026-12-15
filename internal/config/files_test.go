package config

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeFile(t *testing.T, path string, data []byte) string {
	t.Helper()
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func keyPair(t *testing.T, from, until time.Time, ca bool) ([]byte, []byte) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"test.example.org"}, NotBefore: from, NotAfter: until, IsCA: ca, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk})
}

func fixture(t *testing.T, name string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	cert, key := keyPair(t, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), false)
	writeFile(t, filepath.Join(dir, "fullchain.pem"), cert)
	writeFile(t, filepath.Join(dir, "privkey.pem"), key)
	for _, file := range []string{"ha_token", "notify_token", "oauth_client_secret"} {
		writeFile(t, filepath.Join(dir, file), []byte("private-marker-"+file+"\r\n"))
	}
	for _, name := range []string{"state", "installation"} {
		if err := os.Mkdir(filepath.Join(dir, name), 0700); err != nil {
			t.Fatal(err)
		}
	}
	doc := strings.NewReplacer(
		"/run/tls/", dir+"/", "/run/secrets/", dir+"/",
		"/var/lib/alisa-ha-adapter", dir+"/state",
		"/var/lib/alisa-ha-installation", dir+"/installation",
	).Replace(example(t, name))
	return dir, doc
}

func TestLoadExamples(t *testing.T) {
	for _, name := range []string{"household", "studio"} {
		t.Run(name, func(t *testing.T) {
			dir, doc := fixture(t, name)
			if name == "studio" {
				ca, _ := keyPair(t, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), true)
				path := writeFile(t, filepath.Join(dir, "test-ca.pem"), ca)
				doc = replace(t, doc, "  token_file:", "  ca_file: "+path+"\n  token_file:")
			}
			path := writeFile(t, filepath.Join(dir, "input.yaml"), []byte(doc))
			cfg, err := Load(path)
			if err != nil {
				t.Fatal(err)
			}
			if cfg.HomeAssistant.URL != "https://ha.example.org:443" || cfg.TLS.Certificate.PrivateKey == nil || len(cfg.Devices) != 2 {
				t.Fatal("missing transport or devices")
			}
			if cfg.HomeAssistant.Token != "private-marker-ha_token" || cfg.Yandex.NotifyToken != "private-marker-notify_token" || cfg.Yandex.OAuthClientSecret != "private-marker-oauth_client_secret" {
				t.Fatal("wrong file credentials")
			}
			if strings.Contains(fmt.Sprintf("%+v %#v", cfg.HomeAssistant, cfg.Yandex), "private-marker") {
				t.Fatal("printed file credential")
			}
			heat, air := cfg.Devices[0], cfg.Devices[1]
			if name == "studio" {
				if cfg.HomeAssistant.Roots == nil || heat.Step != "0.5" || len(air.Properties) != 2 || air.Properties["humidity"].Primary.Attribute != "current_humidity" || air.Properties["temperature"].Fallback != nil {
					t.Error("wrong studio config")
				}
			} else if cfg.HomeAssistant.Roots != nil || heat.Step != "" || len(air.Properties) != 3 || air.Properties["temperature"].Fallback.Entity != "sensor.switchbot_temperature" {
				t.Error("wrong household config")
			}
			edited := strings.NewReplacer(heat.Name, "Отопление", heat.Entity, "climate.new_name", air.Room, "Новая комната").Replace(doc)
			updated, err := Load(writeFile(t, path, []byte(edited)))
			if err != nil {
				t.Fatal(err)
			}
			if updated.Devices[0].ID != heat.ID || updated.Devices[1].ID != air.ID || updated.Devices[0].Entity != "climate.new_name" {
				t.Error("binding edits changed configured IDs")
			}
		})
	}
}

func TestLocalFiles(t *testing.T) {
	dir, base := fixture(t, "household")
	path := filepath.Join(dir, "input.yaml")
	if _, err := Load(path); err == nil {
		t.Fatal("accepted missing config")
	}
	now := time.Now()
	expired, oldKey := keyPair(t, now.Add(-2*time.Hour), now.Add(-time.Hour), false)
	future, newKey := keyPair(t, now.Add(time.Hour), now.Add(2*time.Hour), false)
	writeFile(t, filepath.Join(dir, "expired"), expired)
	writeFile(t, filepath.Join(dir, "old-key"), oldKey)
	writeFile(t, filepath.Join(dir, "future"), future)
	writeFile(t, filepath.Join(dir, "new-key"), newKey)
	writeFile(t, filepath.Join(dir, "bad"), []byte("private-marker\nsecond-line"))
	writeFile(t, filepath.Join(dir, "blank"), []byte(" \n"))
	expiredCA, _ := keyPair(t, now.Add(-2*time.Hour), now.Add(-time.Hour), true)
	writeFile(t, filepath.Join(dir, "expired-ca"), expiredCA)
	unrelated, _ := keyPair(t, now.Add(-time.Hour), now.Add(time.Hour), true)
	leaf, err := os.ReadFile(filepath.Join(dir, "fullchain.pem"))
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "unrelated"), append(leaf, unrelated...))
	for _, tc := range []struct{ name, old, new, want string }{
		{"missing HA", "/ha_token", "/private-marker", "token_file"},
		{"empty notify", "/notify_token", "/blank", "notify_token_file"},
		{"invalid OAuth", "/oauth_client_secret", "/bad", "oauth_client_secret_file"},
		{"missing field", "  token_file: " + dir + "/ha_token", "", "token_file"},
		{"bad CA", "  token_file:", "  ca_file: " + dir + "/bad\n  token_file:", "ca_file"},
		{"not CA", "  token_file:", "  ca_file: " + dir + "/fullchain.pem\n  token_file:", "ca_file"},
		{"expired CA", "  token_file:", "  ca_file: " + dir + "/expired-ca\n  token_file:", "ca_file"},
		{"wrong issuer", "/fullchain.pem", "/unrelated", "cert_file"},
		{"missing key", "/privkey.pem", "/private-marker", "key_file"},
		{"missing cert", "/fullchain.pem", "/private-marker", "cert_file"},
		{"bad key", "/privkey.pem", "/bad", "key_file"},
		{"wrong key", "/privkey.pem", "/new-key", "key_file"},
		{"expired", "/fullchain.pem\n  key_file: " + dir + "/privkey.pem", "/expired\n  key_file: " + dir + "/old-key", "valid"},
		{"future", "/fullchain.pem\n  key_file: " + dir + "/privkey.pem", "/future\n  key_file: " + dir + "/new-key", "valid"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := replace(t, base, tc.old, tc.new)
			cfg, err := Load(writeFile(t, path, []byte(doc)))
			if cfg != nil || err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "private-marker") {
				t.Errorf("want redacted %s error, got %v", tc.want, err)
			}
		})
	}
}

func TestFileLimit(t *testing.T) {
	dir, base := fixture(t, "studio")
	path := filepath.Join(dir, "input.yaml")
	doc := base + "#" + strings.Repeat("x", (1<<20)-len(base)-1)
	if _, err := Load(writeFile(t, path, []byte(doc))); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(writeFile(t, path, []byte(doc+"x"))); err == nil || !strings.Contains(err.Error(), "1 MiB") {
		t.Errorf("expected file size error, got %v", err)
	}
}
