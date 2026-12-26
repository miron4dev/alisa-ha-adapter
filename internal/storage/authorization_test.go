package storage

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/miron4dev/alisa-ha-adapter/internal/config"
	"github.com/miron4dev/alisa-ha-adapter/internal/device"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/thermostat"
)

func TestGrantTransition(t *testing.T) {
	for _, tc := range []string{"new generation", "new binding in place", "unlink", "refresh", "abort"} {
		t.Run(tc, func(t *testing.T) {
			c := dirs(t)
			must(t, Init(c))
			s := openStore(t, c)
			previous := linked()
			previous.Grant.Spent = []Digest{{20}}
			previous.Notifications.Accepted = map[string]MappedProjection{"heater": previous.Notifications.Queue[0].MappedProjection}
			previous.Notifications.Lost = 3
			previous.Approvals = map[string]thermostat.Approval{"heater": {
				Limits: device.Limits{Min: "12", Max: "25"},
				Range:  device.Range{Min: "16", Max: "22", Precision: "0.5"},
			}}
			must(t, s.Update(t.Context(), func(d *Data) error { *d = previous; return nil }))
			before := read(t, s)
			abort := errors.New("cancel replacement")
			err := s.Update(t.Context(), func(d *Data) error {
				switch tc {
				case "new generation":
					d.Grant = &Grant{
						Binding: d.Grant.Binding, Generation: Digest{11},
						Access: Digest{12}, Refresh: Digest{13}, ConsumedCode: Digest{14},
						AccessExpires: 300, RefreshExpires: 500,
					}
				case "new binding in place":
					d.Grant.Binding, d.Grant.Generation = Digest{15}, Digest{11}
					d.Grant.Access, d.Grant.Refresh, d.Grant.ConsumedCode = Digest{12}, Digest{13}, Digest{14}
				case "unlink":
					d.Grant = nil
				case "refresh":
					d.Grant.Spent = append(d.Grant.Spent, d.Grant.Refresh)
					d.Grant.Access, d.Grant.Refresh = Digest{12}, Digest{13}
				case "abort":
					d.Grant.Generation = Digest{11}
					return abort
				}
				return nil
			})
			must(t, s.Shutdown(t.Context()))
			after := read(t, openStore(t, c))
			if tc == "abort" {
				if !errors.Is(err, abort) || !reflect.DeepEqual(before, after) {
					t.Fatal("aborted replacement changed state")
				}
				return
			}
			must(t, err)
			if after.Revision != before.Revision+1 || !reflect.DeepEqual(after.Data.Approvals, previous.Approvals) {
				t.Fatal("lost approval or unexpected revision")
			}
			got := after.Data
			if tc == "refresh" {
				previous.Grant.Spent = append(previous.Grant.Spent, previous.Grant.Refresh)
				previous.Grant.Access, previous.Grant.Refresh = Digest{12}, Digest{13}
				if !reflect.DeepEqual(got, previous) {
					t.Fatal("rotation lost work or replay history")
				}
				return
			}
			if tc == "unlink" {
				if got.Grant != nil {
					t.Error("unlink retained the grant")
				}
			} else if got.Grant == nil || got.Grant.Access != (Digest{12}) || len(got.Grant.Spent) != 0 {
				t.Error("replacement did not install a fresh token family")
			}
			if len(got.Requests) != 0 || !reflect.DeepEqual(got.Notifications, Notifications{}) {
				t.Error("previous link work survived")
			}
		})
	}
}

func TestQueueRequiresFingerprint(t *testing.T) {
	c := dirs(t)
	must(t, Init(c))
	s := openStore(t, c)
	before := pair(t, c)
	err := s.Update(t.Context(), func(d *Data) error {
		*d = linked()
		d.Notifications.Queue[0].Mapping = ""
		return nil
	})
	if !errors.Is(err, ErrData) || pair(t, c) != before {
		t.Fatal("accepted a queued notification without a mapping fingerprint")
	}
}

func notificationRegistry(t *testing.T, heater string) *device.Registry {
	t.Helper()
	devices := []config.Device{{Type: config.Thermostat, ID: "hall", Name: "Hall", Room: "Hall", Entity: "climate.hall", Min: "15", Max: "23"}}
	if heater != "" {
		devices = append(devices, config.Device{Type: config.Thermostat, ID: "heater", Name: "Heater", Room: "Test", Entity: heater, Min: "15", Max: "23"})
	}
	r, err := device.Compile(devices)
	must(t, err)
	return r
}

func TestPendingNotifications(t *testing.T) {
	for _, tc := range []string{"replaced", "removed", "flush failure"} {
		t.Run(tc, func(t *testing.T) {
			c := dirs(t)
			must(t, Init(c))
			s := openStore(t, c)
			current := notificationRegistry(t, "climate.original")
			heater, err := current.Lookup("heater")
			must(t, err)
			hall, err := current.Lookup("hall")
			must(t, err)
			data := linked()
			retry := NewNotification(heater, 10, Projection{Online: true})
			retry.Attempts = 2
			retry.RetryAt = 50
			keep := NewNotification(hall, 11, Projection{Online: true})
			data.Notifications.Queue = []Notification{retry, keep, NewNotification(heater, 12, Projection{})}
			data.Notifications.Accepted = map[string]MappedProjection{"heater": retry.MappedProjection, "hall": keep.MappedProjection}
			must(t, s.Update(t.Context(), func(d *Data) error { *d = data; return nil }))
			must(t, s.Shutdown(t.Context()))
			s = openStore(t, c)
			pending := func(r *device.Registry) ([]Notification, error) {
				return s.PendingNotifications(t.Context(), data.Grant.Binding, data.Grant.Generation, r)
			}
			before := pair(t, c)
			got, err := pending(current)
			must(t, err)
			if !reflect.DeepEqual(got, data.Notifications.Queue) || got[0].Mapping != heater.Fingerprint() {
				t.Fatal("lost original mapping or retry state")
			}
			for _, wrong := range [][2]Digest{{{21}, data.Grant.Generation}, {data.Grant.Binding, {22}}} {
				if q, err := s.PendingNotifications(t.Context(), wrong[0], wrong[1], current); err != nil || len(q) != 0 {
					t.Fatal("delivered work for an obsolete link")
				}
			}
			if pair(t, c) != before {
				t.Fatal("eligibility check rewrote current work")
			}
			next := notificationRegistry(t, "climate.replacement")
			if tc == "removed" {
				next = notificationRegistry(t, "")
			}
			if tc == "flush failure" {
				s.syncFile = func(*os.File) error { return errors.New("flush failure") }
				if q, err := pending(next); err == nil || len(q) != 0 {
					t.Fatal("released work before cleanup was durable")
				}
				return
			}
			got, err = pending(next)
			must(t, err)
			if !reflect.DeepEqual(got, []Notification{keep}) {
				t.Fatal("did not filter first delivery and retry independently of unaffected work")
			}
			must(t, s.Shutdown(t.Context()))
			s = openStore(t, c)
			got, err = pending(current)
			must(t, err)
			n := read(t, s).Data.Notifications
			if !reflect.DeepEqual(got, []Notification{keep}) || len(n.Accepted) != 1 || !n.Accepted["hall"].Projection.Online {
				t.Fatal("configuration rollback revived old work or removed valid history")
			}
		})
	}
}

func TestInvalidMapping(t *testing.T) {
	for _, malformed := range []string{"", strings.Repeat("0", 64), strings.Repeat("g", 64), strings.Repeat("1", 63)} {
		data := linked()
		data.Notifications.Queue[0].Mapping = malformed
		if data.valid() {
			t.Fatal("invalid notification fingerprint accepted")
		}
		data.Notifications.Accepted = map[string]MappedProjection{"heater": data.Notifications.Queue[0].MappedProjection}
		data.Notifications.Queue = nil
		if data.valid() {
			t.Fatal("invalid accepted fingerprint persisted")
		}
	}
}

func TestRejectGrantReuse(t *testing.T) {
	for _, tc := range []string{"binding without generation", "access", "refresh", "consumed code", "swapped credentials", "spent refresh", "invalid replacement data"} {
		t.Run(tc, func(t *testing.T) {
			c := dirs(t)
			must(t, Init(c))
			s := openStore(t, c)
			previous := linked()
			previous.Grant.Spent = []Digest{{20}}
			must(t, s.Update(t.Context(), func(d *Data) error { *d = previous; return nil }))
			before := pair(t, c)
			err := s.Update(t.Context(), func(d *Data) error {
				g := d.Grant
				g.Generation = Digest{11}
				g.Access, g.Refresh, g.ConsumedCode = Digest{12}, Digest{13}, Digest{14}
				switch tc {
				case "binding without generation":
					g.Binding, g.Generation = Digest{15}, previous.Grant.Generation
				case "access":
					g.Access = previous.Grant.Access
				case "refresh":
					g.Refresh = previous.Grant.Refresh
				case "consumed code":
					g.ConsumedCode = previous.Grant.ConsumedCode
				case "swapped credentials":
					g.Access = previous.Grant.Refresh
				case "spent refresh":
					g.Refresh = g.Spent[0]
					clear(g.Spent)
				case "invalid replacement data":
					g.Access = Digest{}
				}
				return nil
			})
			if !errors.Is(err, ErrData) {
				t.Errorf("replacement returned %v, want ErrData", err)
			}
			if pair(t, c) != before {
				t.Error("rejected replacement changed files")
			}
			must(t, s.Shutdown(t.Context()))
			if !reflect.DeepEqual(read(t, openStore(t, c)).Data, previous) {
				t.Error("original grant or pending work lost after restart")
			}
		})
	}
}

func TestAcceptedWithoutQueuedEvents(t *testing.T) {
	for _, tc := range []string{"removed", "remapped", "flush failure"} {
		t.Run(tc, func(t *testing.T) {
			c := dirs(t)
			must(t, Init(c))
			s := openStore(t, c)
			data := linked()
			data.Notifications.Queue = nil
			current := notificationRegistry(t, "climate.original")
			heater, err := current.Lookup("heater")
			must(t, err)
			hall, err := current.Lookup("hall")
			must(t, err)
			data.Notifications.Accepted = map[string]MappedProjection{
				"heater": NewNotification(heater, 10, Projection{Online: true, Target: json.Number("21.5")}).MappedProjection,
				"hall":   NewNotification(hall, 11, Projection{Online: true}).MappedProjection,
			}
			must(t, s.Update(t.Context(), func(d *Data) error { *d = data; return nil }))
			before := read(t, s)
			must(t, s.Shutdown(t.Context()))
			s = openStore(t, c)
			next := notificationRegistry(t, "")
			if tc == "remapped" {
				next = notificationRegistry(t, "climate.replacement")
			}
			if tc == "flush failure" {
				s.syncFile = func(*os.File) error { return errors.New("flush failure") }
			}
			q, err := s.PendingNotifications(t.Context(), data.Grant.Binding, data.Grant.Generation, next)
			if len(q) != 0 {
				t.Fatal("unexpected pending work")
			}
			if tc == "flush failure" {
				if err == nil {
					t.Fatal("skipped durable cleanup")
				}
				return
			}
			must(t, err)
			must(t, s.Shutdown(t.Context()))
			s = openStore(t, c)
			got := read(t, s)
			accepted := got.Data.Notifications.Accepted
			if got.Revision != before.Revision+1 || len(accepted) != 1 || accepted["hall"] != data.Notifications.Accepted["hall"] {
				t.Fatal("stale reading retained or unaffected history lost after restart")
			}
			_, err = s.PendingNotifications(t.Context(), data.Grant.Binding, data.Grant.Generation, next)
			must(t, err)
			if read(t, s).Revision != got.Revision {
				t.Fatal("rewrote unchanged projections")
			}
		})
	}
}

func TestQueuedAndAcceptedMappingsAreIndependent(t *testing.T) {
	c := dirs(t)
	must(t, Init(c))
	s := openStore(t, c)
	registry := notificationRegistry(t, "climate.current")
	heater, err := registry.Lookup("heater")
	must(t, err)
	hall, err := registry.Lookup("hall")
	must(t, err)
	current := NewNotification(heater, 12, Projection{Online: true})
	keep := NewNotification(hall, 13, Projection{Online: true})
	data := linked()
	stale := data.Notifications.Queue[0]
	data.Notifications.Queue = []Notification{stale, keep}
	data.Notifications.Accepted = map[string]MappedProjection{
		"heater": current.MappedProjection,
		"hall":   stale.MappedProjection,
	}
	must(t, s.Update(t.Context(), func(d *Data) error { *d = data; return nil }))
	before := read(t, s).Revision
	q, err := s.PendingNotifications(t.Context(), data.Grant.Binding, data.Grant.Generation, registry)
	must(t, err)
	must(t, s.Shutdown(t.Context()))
	got := read(t, openStore(t, c))
	want := map[string]MappedProjection{"heater": current.MappedProjection}
	if got.Revision != before+1 || !reflect.DeepEqual(q, []Notification{keep}) ||
		!reflect.DeepEqual(got.Data.Notifications.Accepted, want) {
		t.Fatal("queue and accepted readings were not reconciled independently in one commit")
	}
}

func TestReplayDigestByteBound(t *testing.T) {
	g := Grant{Spent: make([]Digest, MaxSpent)}
	if len(g.ConsumedCode)+len(g.Spent)*len(g.Spent[0]) != 131104 {
		t.Fatal("unexpected replay digest budget")
	}
}

func makeSpent(n int) []Digest {
	out := make([]Digest, n)
	for i := range out {
		out[i][0] = 0x80
		binary.BigEndian.PutUint64(out[i][24:], uint64(i+1))
	}
	return out
}

func TestReplayCapacityAndCleanup(t *testing.T) {
	for _, end := range []string{"unlink", "revoke", "replace"} {
		t.Run(end, func(t *testing.T) {
			c := dirs(t)
			must(t, Init(c))
			s := openStore(t, c)
			data := linked()
			data.Grant.Spent = makeSpent(MaxSpent - 1)
			must(t, s.Update(t.Context(), func(d *Data) error { *d = data; return nil }))
			firstRefresh := data.Grant.Refresh
			must(t, s.UpdateGrant(t.Context(), func(tx *GrantTransaction) error {
				if tx.Full() {
					t.Fatal("4095 spent digests reported full")
				}
				tx.Grant.Access, tx.Grant.Refresh = Digest{31}, Digest{32}
				return nil
			}))
			must(t, s.Shutdown(t.Context()))
			s = openStore(t, c)
			atCap := read(t, s)
			if len(atCap.Data.Grant.Spent) != MaxSpent || atCap.Data.Grant.Spent[0] != data.Grant.Spent[0] || atCap.Data.Grant.Spent[MaxSpent-1] != firstRefresh {
				t.Fatal("replay set corrupted at 4096 boundary")
			}
			before := pair(t, c)
			// Over-capacity direct update and over-capacity rotation must both fail without mutating files.
			if err := s.Update(t.Context(), func(d *Data) error {
				d.Grant.Spent = append(d.Grant.Spent, Digest{99})
				return nil
			}); !errors.Is(err, ErrData) {
				t.Fatalf("4097 spent digests returned %v, want ErrData", err)
			}
			if err := s.UpdateGrant(t.Context(), func(tx *GrantTransaction) error {
				if !tx.Full() || !tx.Spent(data.Grant.Spent[0]) || !tx.Spent(firstRefresh) {
					t.Fatal("full replay history not observable")
				}
				tx.Grant.Access, tx.Grant.Refresh = Digest{33}, Digest{34}
				return nil
			}); !errors.Is(err, ErrData) {
				t.Fatalf("rotation at capacity returned %v, want ErrData", err)
			}
			unknown := Digest{0x7f}
			abort := errors.New("unknown")
			if err := s.UpdateGrant(t.Context(), func(tx *GrantTransaction) error {
				if testing.AllocsPerRun(50, func() {
					if tx.Spent(unknown) {
						t.Fatal("false match at capacity")
					}
				}) != 0 {
					t.Fatal("unknown token lookup allocated at full replay capacity")
				}
				return abort
			}); !errors.Is(err, abort) {
				t.Fatalf("aborted lookup returned %v", err)
			}
			if pair(t, c) != before {
				t.Fatal("rejected capacity/unknown lookups changed files")
			}
			switch end {
			case "unlink":
				must(t, s.UpdateGrant(t.Context(), func(tx *GrantTransaction) error { tx.Grant = nil; return nil }))
			case "revoke":
				must(t, s.Revoke(t.Context(), atCap.Data.Grant.Generation))
			case "replace":
				must(t, s.UpdateGrant(t.Context(), func(tx *GrantTransaction) error {
					tx.Grant = &Grant{
						Binding: atCap.Data.Grant.Binding, Generation: Digest{41},
						Access: Digest{42}, Refresh: Digest{43}, ConsumedCode: Digest{44},
						AccessExpires: 400, RefreshExpires: 600,
					}
					return nil
				}))
			}
			must(t, s.Shutdown(t.Context()))
			after := read(t, openStore(t, c))
			if after.Revision != atCap.Revision+1 || len(after.Data.Requests) != 0 || !reflect.DeepEqual(after.Data.Notifications, Notifications{}) {
				t.Fatal("link-scoped work survived cleanup")
			}
			if end == "replace" {
				if after.Data.Grant == nil || after.Data.Grant.Generation != (Digest{41}) || len(after.Data.Grant.Spent) != 0 {
					t.Fatal("replacement retained previous replay history")
				}
			} else if after.Data.Grant != nil {
				t.Fatal("revoked grant survived restart")
			}
		})
	}
}

func TestGrantTransactionHistory(t *testing.T) {
	c := dirs(t)
	must(t, Init(c))
	s := openStore(t, c)
	data := linked()
	data.Grant.Spent = []Digest{{20}}
	must(t, s.Update(t.Context(), func(d *Data) error { *d = data; return nil }))
	before := read(t, s)
	abort := errors.New("reject")
	err := s.UpdateGrant(t.Context(), func(tx *GrantTransaction) error {
		if tx.Grant.Spent != nil || !tx.Spent(Digest{20}) {
			t.Fatal("history is missing or mutable")
		}
		if testing.AllocsPerRun(100, func() {
			if tx.Spent(Digest{21}) {
				t.Fatal("false match")
			}
		}) != 0 {
			t.Fatal("unknown token allocated replay records")
		}
		tx.Grant.Refresh = Digest{22}
		return abort
	})
	if !errors.Is(err, abort) || !reflect.DeepEqual(before, read(t, s)) {
		t.Fatal("aborted lookup changed grant")
	}
	for _, change := range []func(*GrantTransaction){
		func(tx *GrantTransaction) { tx.Grant.Spent = []Digest{{30}} },
		func(tx *GrantTransaction) { tx.Grant.Access = Digest{30} },
	} {
		err = s.UpdateGrant(t.Context(), func(tx *GrantTransaction) error { change(tx); return nil })
		if !errors.Is(err, ErrData) {
			t.Fatal("invalid rotation accepted")
		}
	}
	must(t, s.UpdateGrant(t.Context(), func(tx *GrantTransaction) error {
		tx.Grant.Access, tx.Grant.Refresh = Digest{31}, Digest{32}
		return nil
	}))
	data.Grant.Spent = append(data.Grant.Spent, data.Grant.Refresh)
	data.Grant.Access, data.Grant.Refresh = Digest{31}, Digest{32}
	if !reflect.DeepEqual(read(t, s).Data, data) {
		t.Fatal("rotation lost evidence or linked work")
	}
}

func TestPendingNotificationsForBrokerMappingAndProjectionValidation(t *testing.T) {
	c := dirs(t)
	must(t, Init(c))
	s := openStore(t, c)
	defer s.Close()

	brokerFP := strings.Repeat("b", 64)
	staleFP := strings.Repeat("c", 64)
	data := linked()
	keep := NewNotificationWithMapping("heater", brokerFP, 10, Projection{Online: true, Target: json.Number("21.5")})
	drop := NewNotificationWithMapping("hall", staleFP, 11, Projection{Online: true, Temperature: json.Number("20.0")})
	data.Notifications.Queue = []Notification{keep, drop}
	data.Notifications.Accepted = map[string]MappedProjection{
		"heater": keep.MappedProjection,
		"hall":   drop.MappedProjection,
	}
	must(t, s.Update(t.Context(), func(d *Data) error { *d = data; return nil }))

	// Broker-mode mapping resolver preserves Broker-HMAC-tagged notifications
	// while pruning stale ones (unlike Registry.Fingerprint which only has logical FPs).
	got, err := s.PendingNotificationsFor(t.Context(), data.Grant.Binding, data.Grant.Generation, func(id string) (string, bool) {
		if id == "heater" {
			return brokerFP, true
		}
		return strings.Repeat("d", 64), true
	})
	if err != nil {
		t.Fatalf("PendingNotificationsFor: %v", err)
	}
	if !reflect.DeepEqual(got, []Notification{keep}) {
		t.Fatalf("PendingNotificationsFor queue = %+v, want [%+v]", got, keep)
	}
	snap := read(t, s)
	if len(snap.Data.Notifications.Accepted) != 1 || snap.Data.Notifications.Accepted["heater"].Projection.Target != json.Number("21.5") {
		t.Fatalf("PendingNotificationsFor accepted = %+v", snap.Data.Notifications.Accepted)
	}

	// Non-finite, non-RFC-8259, or oversized json.Number in Projection must be rejected fail-closed.
	for _, bad := range []json.Number{
		"NaN", "Inf", "-Inf", "1e999",
		"+5", "0x1p3", "1_000", ".5", "5.", "01",
		"not-a-number", json.Number(strings.Repeat("9", 65)),
	} {
		err := s.Update(t.Context(), func(d *Data) error {
			d.Notifications.Queue = []Notification{NewNotificationWithMapping("heater", brokerFP, 12, Projection{Online: true, Target: bad})}
			return nil
		})
		if !errors.Is(err, ErrData) {
			t.Fatalf("Projection Target=%q: got %v, want ErrData", bad, err)
		}
	}

	// Valid RFC 8259 finite JSON numbers (zero, negative, exponent) must be accepted.
	for _, good := range []json.Number{"0", "-0", "-12.5", "1.5e2"} {
		if err := s.Update(t.Context(), func(d *Data) error {
			d.Notifications.Queue = []Notification{NewNotificationWithMapping("heater", brokerFP, 13, Projection{Online: true, Target: good})}
			return nil
		}); err != nil {
			t.Fatalf("Projection Target=%q: unexpected error %v", good, err)
		}
	}
}
