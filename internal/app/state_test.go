package app

import (
	"log/slog"
	"os"
	"testing"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/internal/config"
	"github.com/miron4dev/alisa-ha-adapter/internal/device"
	"github.com/miron4dev/alisa-ha-adapter/internal/homeassistant"
	"github.com/miron4dev/alisa-ha-adapter/internal/storage"
)

func newTestAdapter(t *testing.T) (*adapter, *config.Config) {
	t.Helper()
	c := &config.Config{StateDir: t.TempDir(), InstallationDir: t.TempDir(),
		HomeAssistant: config.HomeAssistant{URL: "https://ha.example:443", Token: "fake"},
		Yandex:        config.Yandex{SkillID: "test", OAuthClientID: "example"},
	}
	for _, path := range []string{c.StateDir, c.InstallationDir} {
		if err := os.Chmod(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	reg, err := device.Compile([]config.Device{{ID: "heat", Type: config.Thermostat, Room: "room", Name: "heat", Entity: "climate.test", Min: "15", Max: "23"}})
	if err != nil {
		t.Fatal(err)
	}
	ha, err := homeassistant.New(c.HomeAssistant, reg)
	if err != nil {
		t.Fatal(err)
	}
	if err = storage.Init(c); err != nil {
		t.Fatal(err)
	}
	store, err := storage.Open(c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(store.Close)
	a := &adapter{ha: ha, reg: reg, store: store, log: slog.New(slog.DiscardHandler)}
	a.initBackend()
	return a, c
}

func TestRestoreLink(t *testing.T) {
	a, c := newTestAdapter(t)
	store := a.store
	v, err := store.Read(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	g := storage.Grant{Binding: binding(c, v.InstallationID), Generation: storage.Digest{1}, Access: storage.Digest{2}, Refresh: storage.Digest{3}, ConsumedCode: storage.Digest{4}, AccessExpires: 1, RefreshExpires: time.Now().Unix() + 1000}
	save := func() {
		t.Helper()
		if err := store.Update(t.Context(), func(data *storage.Data) error { data.Grant = &g; return nil }); err != nil {
			t.Fatal(err)
		}
	}
	check := func(linked bool) {
		t.Helper()
		if err := a.restore(t.Context(), c); err != nil {
			t.Fatal(err)
		}
		v, err := store.Read(t.Context())
		if err != nil || (v.Data.Grant != nil) != linked {
			t.Fatalf("wanted linked=%t, read error %v", linked, err)
		}
	}
	save()
	c.HomeAssistant.Token = "rotated"
	c.Yandex.OAuthClientSecret = "rotated-client"
	c.Yandex.NotifyToken = "rotated-notify"
	// config.Load normalizes the origin before restore.
	equivalent, err := (config.HomeAssistant{URL: "HTTPS://HA.Example/"}).Origin()
	if err != nil {
		t.Fatal(err)
	}
	c.HomeAssistant.URL = equivalent
	check(true)

	// Changing SkillID revokes the grant, and reverting does not resurrect it.
	c.Yandex.SkillID = "replacement"
	check(false)
	c.Yandex.SkillID = "test"
	check(false)

	// Changing HA URL revokes the grant.
	save()
	origURL := c.HomeAssistant.URL
	c.HomeAssistant.URL = "https://other-ha.example:443"
	check(false)
	c.HomeAssistant.URL = origURL
	check(false)
	save()
	c.HomeAssistant.URL = "https://ha.example:8443"
	check(false)
	c.HomeAssistant.URL = origURL
	check(false)

	// Changing OAuthClientID revokes the grant.
	save()
	origClient := c.Yandex.OAuthClientID
	c.Yandex.OAuthClientID = "other-client"
	check(false)
	c.Yandex.OAuthClientID = origClient
	check(false)

	// A grant copied from another installation cannot be resumed.
	other := v.InstallationID
	other[0] ^= 1
	g.Binding = binding(c, other)
	save()
	check(false)
	g.Binding = binding(c, v.InstallationID)
	check(false)

	// Startup prunes obsolete notifications when device mapping changes while preserving matching ones.
	d, err := a.reg.Lookup("heat")
	if err != nil {
		t.Fatal(err)
	}
	validNote := storage.NewNotification(d, 100, storage.Projection{Online: true})
	staleNote := storage.Notification{
		Time: 101, Device: "removed-device",
		MappedProjection: storage.MappedProjection{
			Mapping:    d.Fingerprint(),
			Projection: storage.Projection{Online: true},
		},
	}
	if err := store.Update(t.Context(), func(data *storage.Data) error {
		data.Grant = &g
		data.Notifications.Queue = []storage.Notification{validNote, staleNote}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	check(true)
	vAfter, err := store.Read(t.Context())
	if err != nil || len(vAfter.Data.Notifications.Queue) != 1 || vAfter.Data.Notifications.Queue[0].Device != "heat" {
		t.Fatalf("expected stale notification pruned on restore, got %+v err=%v", vAfter.Data.Notifications.Queue, err)
	}

	g.RefreshExpires = 1
	save()
	check(false)
}
