package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// External JSON shapes matching the documented on-disk storage format without
// importing any adapter packages.
type storeSnapshot struct {
	Version        int       `json:"version"`
	InstallationID string    `json:"installation_id"`
	Revision       uint64    `json:"revision"`
	Data           storeData `json:"data"`
}

type storeData struct {
	Grant         *storeGrant        `json:"grant,omitempty"`
	Approvals     jsontext.Value     `json:"approvals,omitempty"`
	Requests      []storeRequest     `json:"requests,omitempty"`
	Notifications storeNotifications `json:"notifications"`
}

type storeGrant struct {
	Binding        string   `json:"binding"`
	Generation     string   `json:"generation"`
	Access         string   `json:"access"`
	AccessExpires  int64    `json:"access_expires"`
	Refresh        string   `json:"refresh"`
	RefreshExpires int64    `json:"refresh_expires"`
	ConsumedCode   string   `json:"consumed_code"`
	Spent          []string `json:"spent,omitempty"`
}

type storeRequest struct {
	ID           string            `json:"id"`
	Payload      string            `json:"payload,omitempty"`
	Mapping      string            `json:"mapping,omitempty"`
	Expires      int64             `json:"expires"`
	ExpiresNanos int               `json:"expires_nanos,omitzero"`
	Pending      bool              `json:"pending,omitzero"`
	Discarded    bool              `json:"discarded,omitzero"`
	Results      map[string]string `json:"results,omitempty"`
}

type storeNotifications struct {
	Descriptor string         `json:"descriptor"`
	Accepted   jsontext.Value `json:"accepted,omitempty"`
	Queue      jsontext.Value `json:"queue,omitempty"`
	Lost       uint64         `json:"lost"`
}

type storeRecord struct {
	Version        int    `json:"version"`
	InstallationID string `json:"installation_id"`
	Revision       uint64 `json:"revision"`
	Digest         string `json:"sha256"`
	Marker         string `json:"marker"`
}

var zeroHexDigest = strings.Repeat("0", 64)

var (
	errReadPair     = errors.New("cannot read fixture pair")
	errMissingGrant = errors.New("missing fixture grant")
	errWritePair    = errors.New("cannot write fixture pair")
)

func readPair(root string) (storeSnapshot, storeRecord, []byte, error) {
	stateRaw, err := os.ReadFile(filepath.Join(root, "state", "state.json"))
	if err != nil {
		return storeSnapshot{}, storeRecord{}, nil, err
	}
	recRaw, err := os.ReadFile(filepath.Join(root, "installation", "installation.json"))
	if err != nil {
		return storeSnapshot{}, storeRecord{}, nil, err
	}
	var snap storeSnapshot
	if err := jsonv2.Unmarshal(stateRaw, &snap, jsonv2.RejectUnknownMembers(true)); err != nil {
		return storeSnapshot{}, storeRecord{}, nil, err
	}
	var rec storeRecord
	if err := jsonv2.Unmarshal(recRaw, &rec, jsonv2.RejectUnknownMembers(true)); err != nil {
		return storeSnapshot{}, storeRecord{}, nil, err
	}
	return snap, rec, stateRaw, nil
}

func writePair(root string, snap storeSnapshot, rec storeRecord) error {
	stateRaw, err := jsonv2.Marshal(snap, jsonv2.Deterministic(true))
	if err != nil {
		return err
	}
	sum := sha256.Sum256(stateRaw)
	rec.Digest = hex.EncodeToString(sum[:])
	recRaw, err := jsonv2.Marshal(rec, jsonv2.Deterministic(true))
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(root, "state", "state.json"), stateRaw, 0o600); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(root, "installation", "installation.json"), recRaw, 0o600)
}

func randomHexDigest() string {
	var b [32]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func randomToken() string {
	var b [32]byte
	_, _ = rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}

func hashTokenHex(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func emptyNotifications(n storeNotifications) bool {
	return n.Descriptor == zeroHexDigest &&
		len(n.Accepted) == 0 && len(n.Queue) == 0 && n.Lost == 0
}

func seedSpent(root string, count int) error {
	snap, rec, _, err := readPair(root)
	if err != nil || snap.Data.Grant == nil {
		return errAssertion
	}
	oldest := randomToken()
	if err := os.WriteFile(filepath.Join(root, "tokens", "oldest"), []byte(oldest), 0o600); err != nil {
		return err
	}
	spent := make([]string, count)
	spent[0] = hashTokenHex(oldest)
	for i := 1; i < count; i++ {
		var buf [16]byte
		copy(buf[:8], "spent---")
		binary.BigEndian.PutUint64(buf[8:], uint64(i))
		sum := sha256.Sum256(buf[:])
		spent[i] = hex.EncodeToString(sum[:])
	}
	snap.Data.Grant.Spent = spent
	return writePair(root, snap, rec)
}

func offlineStore(action string) error {
	return offlineStoreAt("/", action, time.Now)
}

func offlineStoreAt(root, action string, now func() time.Time) error {
	switch action {
	case "count", "bytes":
		return seedActions(root, action)
	case "seed-spent-4095":
		return seedSpent(root, 4095)
	case "seed-spent-4096":
		return seedSpent(root, 4096)
	case "check-spent-4096":
		snap, _, _, err := readPair(root)
		if err != nil || snap.Data.Grant == nil || len(snap.Data.Grant.Spent) != 4096 {
			return errAssertion
		}
		return nil
	case "expire-access":
		snap, rec, _, err := readPair(root)
		if err != nil || snap.Data.Grant == nil {
			return errAssertion
		}
		snap.Data.Grant.AccessExpires = now().Unix() - 60
		return writePair(root, snap, rec)
	case "expire-refresh":
		snap, rec, _, err := readPair(root)
		if err != nil || snap.Data.Grant == nil {
			return errAssertion
		}
		snap.Data.Grant.RefreshExpires = now().Unix() - 60
		return writePair(root, snap, rec)
	case "expire-soon":
		snap, rec, _, err := readPair(root)
		if err != nil || snap.Data.Grant == nil {
			return errAssertion
		}
		snap.Data.Grant.RefreshExpires = now().Unix() + 10
		return writePair(root, snap, rec)
	case "seed-pending":
		snap, rec, _, err := readPair(root)
		if err != nil {
			return errReadPair
		}
		if snap.Data.Grant == nil {
			return errMissingGrant
		}
		snap.Data.Requests = []storeRequest{{
			ID:      randomHexDigest(),
			Payload: randomHexDigest(),
			Mapping: randomHexDigest(),
			Expires: now().Unix() + 600,
			Pending: true,
		}}
		snap.Data.Notifications.Descriptor = randomHexDigest()
		snap.Data.Notifications.Lost = 1
		if err := writePair(root, snap, rec); err != nil {
			return errWritePair
		}
		return nil
	case "check-unlinked":
		snap, rec, raw, err := readPair(root)
		if err != nil {
			return errAssertion
		}
		sum := sha256.Sum256(raw)
		if rec.Marker != "clean" || rec.Digest != hex.EncodeToString(sum[:]) ||
			snap.InstallationID != rec.InstallationID || snap.Revision != rec.Revision ||
			snap.Data.Grant != nil || len(snap.Data.Requests) != 0 || !emptyNotifications(snap.Data.Notifications) {
			return errAssertion
		}
		return nil
	case "save-install-id":
		snap, _, _, err := readPair(root)
		if err != nil || snap.InstallationID == "" {
			return errAssertion
		}
		return os.WriteFile(filepath.Join(root, "offline", "orig-install-id"), []byte(snap.InstallationID), 0o600)
	case "check-new-install-id":
		if err := offlineStoreAt(root, "check-unlinked", now); err != nil {
			return err
		}
		orig, err := os.ReadFile(filepath.Join(root, "offline", "orig-install-id"))
		if err != nil {
			return err
		}
		snap, _, _, err := readPair(root)
		if err != nil || snap.InstallationID == string(orig) {
			return errAssertion
		}
		return nil
	case "mismatch-install-id":
		snap, rec, _, err := readPair(root)
		if err != nil {
			return errAssertion
		}
		other := randomHexDigest()
		for other == snap.InstallationID {
			other = randomHexDigest()
		}
		rec.InstallationID = other
		return writePair(root, snap, rec)
	case "change-install-id":
		snap, rec, _, err := readPair(root)
		if err != nil {
			return errAssertion
		}
		other := randomHexDigest()
		for other == snap.InstallationID {
			other = randomHexDigest()
		}
		snap.InstallationID = other
		rec.InstallationID = other
		return writePair(root, snap, rec)
	case "revert-install-id":
		orig, err := os.ReadFile(filepath.Join(root, "offline", "orig-install-id"))
		if err != nil {
			return err
		}
		snap, rec, _, err := readPair(root)
		if err != nil {
			return errAssertion
		}
		snap.InstallationID = string(orig)
		rec.InstallationID = string(orig)
		return writePair(root, snap, rec)
	case "rotate-secrets":
		oldClient, err := os.ReadFile(filepath.Join(root, "secrets", "oauth_client_secret"))
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(root, "tokens", "old-client"), oldClient, 0o600); err != nil {
			return err
		}
		for _, name := range []string{"ha_token", "notify_token", "oauth_client_secret"} {
			value := []byte("mir38-" + name + "-rot-" + rand.Text())
			if err := os.WriteFile(filepath.Join(root, "secrets", name), value, 0o600); err != nil {
				return err
			}
			if name == "ha_token" {
				if err := os.WriteFile(filepath.Join(root, "roots", "ha_token"), value, 0o600); err != nil {
					return err
				}
			}
			if name == "oauth_client_secret" {
				if err := os.WriteFile(filepath.Join(root, "tokens", "client"), value, 0o600); err != nil {
					return err
				}
			}
		}
		return nil
	default:
		return errAssertion
	}
}
