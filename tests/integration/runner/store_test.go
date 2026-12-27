package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func setupTestStore(t *testing.T, withGrant bool) string {
	t.Helper()
	root := t.TempDir()
	for _, dir := range []string{"state", "installation", "tokens", "offline", "secrets", "roots"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	id := randomHexDigest()
	snap := storeSnapshot{
		Version:        1,
		InstallationID: id,
		Revision:       3,
		Data: storeData{
			Notifications: storeNotifications{Descriptor: zeroHexDigest},
		},
	}
	if withGrant {
		snap.Data.Grant = &storeGrant{
			Binding:        randomHexDigest(),
			Generation:     randomHexDigest(),
			Access:         randomHexDigest(),
			AccessExpires:  1_900_000_000,
			Refresh:        randomHexDigest(),
			RefreshExpires: 1_915_000_000,
			ConsumedCode:   randomHexDigest(),
		}
	}
	rec := storeRecord{
		Version:        1,
		InstallationID: id,
		Revision:       3,
		Marker:         "clean",
	}
	if err := writePair(root, snap, rec); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestSeedPendingDiagnostics(t *testing.T) {
	root := setupTestStore(t, false)
	if err := offlineStoreAt(root, "seed-pending", time.Now); !errors.Is(err, errMissingGrant) {
		t.Fatal("expected a missing grant diagnostic")
	}
	if err := os.WriteFile(filepath.Join(root, "state", "state.json"), []byte("mir38-private"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := offlineStoreAt(root, "seed-pending", time.Now); !errors.Is(err, errReadPair) {
		t.Fatal("expected a sanitized read diagnostic")
	}
	root = setupTestStore(t, true)
	// now runs after reading the pair but before writing pending work.
	blockWrite := func() time.Time {
		if err := os.Rename(filepath.Join(root, "state"), filepath.Join(root, "saved")); err != nil {
			t.Fatal(err)
		}
		return time.Unix(1_800_000_000, 0)
	}
	if err := offlineStoreAt(root, "seed-pending", blockWrite); !errors.Is(err, errWritePair) {
		t.Fatal("expected a sanitized write diagnostic")
	}
}

func TestOfflineStoreMutations(t *testing.T) {
	fixed := func() time.Time { return time.Unix(1_800_000_000, 0) }
	root := setupTestStore(t, true)
	if err := offlineStoreAt(root, "save-install-id", fixed); err != nil {
		t.Fatal(err)
	}
	if err := offlineStoreAt(root, "seed-spent-4095", fixed); err != nil {
		t.Fatal(err)
	}
	snap, rec, _, err := readPair(root)
	if err != nil || len(snap.Data.Grant.Spent) != 4095 {
		t.Fatal("expected 4095 spent digests")
	}
	oldest, err := os.ReadFile(filepath.Join(root, "tokens", "oldest"))
	if err != nil || hashTokenHex(string(oldest)) != snap.Data.Grant.Spent[0] {
		t.Fatal("oldest token does not match spent[0]")
	}
	if err := offlineStoreAt(root, "seed-spent-4096", fixed); err != nil {
		t.Fatal(err)
	}
	if err := offlineStoreAt(root, "check-spent-4096", fixed); err != nil {
		t.Fatal(err)
	}
	if err := offlineStoreAt(root, "expire-access", fixed); err != nil {
		t.Fatal(err)
	}
	if snap, _, _, err = readPair(root); err != nil || snap.Data.Grant.AccessExpires != fixed().Unix()-60 {
		t.Fatal("access_expires not updated")
	}
	if err := offlineStoreAt(root, "expire-refresh", fixed); err != nil {
		t.Fatal(err)
	}
	if snap, _, _, err = readPair(root); err != nil || snap.Data.Grant.RefreshExpires != fixed().Unix()-60 {
		t.Fatal("refresh_expires not updated")
	}
	if err := offlineStoreAt(root, "expire-soon", fixed); err != nil {
		t.Fatal(err)
	}
	if snap, _, _, err = readPair(root); err != nil || snap.Data.Grant.RefreshExpires != fixed().Unix()+10 {
		t.Fatal("expire-soon not updated")
	}
	if err := offlineStoreAt(root, "seed-pending", fixed); err != nil {
		t.Fatal(err)
	}
	if snap, _, _, err = readPair(root); err != nil || len(snap.Data.Requests) != 1 || !snap.Data.Requests[0].Pending ||
		snap.Data.Notifications.Descriptor == zeroHexDigest || snap.Data.Notifications.Lost != 1 {
		t.Fatal("pending work not seeded")
	}
	origID := snap.InstallationID
	if err := offlineStoreAt(root, "mismatch-install-id", fixed); err != nil {
		t.Fatal(err)
	}
	if snap, rec, _, err = readPair(root); err != nil || snap.InstallationID == rec.InstallationID {
		t.Fatal("mismatch-install-id did not diverge IDs")
	}
	if err := offlineStoreAt(root, "change-install-id", fixed); err != nil {
		t.Fatal(err)
	}
	if snap, rec, _, err = readPair(root); err != nil || snap.InstallationID != rec.InstallationID || snap.InstallationID == origID {
		t.Fatal("change-install-id did not match new ID")
	}
	if err := offlineStoreAt(root, "revert-install-id", fixed); err != nil {
		t.Fatal(err)
	}
	if snap, rec, _, err = readPair(root); err != nil || snap.InstallationID != origID || rec.InstallationID != origID {
		t.Fatal("revert-install-id did not restore ID")
	}
	if err := offlineStoreAt(root, "check-unlinked", fixed); err == nil {
		t.Fatal("linked store passed check-unlinked")
	}
}

func TestOfflineStoreUnlinkedAndSecrets(t *testing.T) {
	fixed := func() time.Time { return time.Unix(1_800_000_000, 0) }
	root := setupTestStore(t, false)
	if err := offlineStoreAt(root, "save-install-id", fixed); err != nil {
		t.Fatal(err)
	}
	if err := offlineStoreAt(root, "check-unlinked", fixed); err != nil {
		t.Fatal(err)
	}
	if err := offlineStoreAt(root, "check-new-install-id", fixed); err == nil {
		t.Fatal("unchanged install id passed check-new-install-id")
	}
	if err := offlineStoreAt(root, "change-install-id", fixed); err != nil {
		t.Fatal(err)
	}
	if err := offlineStoreAt(root, "check-new-install-id", fixed); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ha_token", "notify_token", "oauth_client_secret"} {
		if err := os.WriteFile(filepath.Join(root, "secrets", name), []byte("mir38-old-"+name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := offlineStoreAt(root, "rotate-secrets", fixed); err != nil {
		t.Fatal(err)
	}
	old, err := os.ReadFile(filepath.Join(root, "tokens", "old-client"))
	if err != nil || string(old) != "mir38-old-oauth_client_secret" {
		t.Fatal("old client secret not preserved")
	}
	cur, err := os.ReadFile(filepath.Join(root, "tokens", "client"))
	sec, err2 := os.ReadFile(filepath.Join(root, "secrets", "oauth_client_secret"))
	if err != nil || err2 != nil || string(cur) != string(sec) || string(cur) == string(old) {
		t.Fatal("client secret not rotated consistently")
	}
}
