package storage

import (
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
			previous.Notifications.Accepted = map[string]Projection{"heater": {Online: true}}
			previous.Notifications.Lost = 3
			previous.Approvals = map[string]thermostat.Approval{"heater": {
				Limits: device.Limits{Min: "12", Max: "25"},
				Range:  device.Range{Min: "16", Max: "22", Precision: "0.5"},
			}}
			must(t, s.Update(func(d *Data) error { *d = previous; return nil }))
			before := read(t, s)
			abort := errors.New("cancel replacement")
			err := s.Update(func(d *Data) error {
				switch tc {
				case "new generation":
					d.Grant = &Grant{
						Binding: d.Grant.Binding, Generation: Digest{11},
						Access: Digest{12}, Refresh: Digest{13}, ConsumedCode: Digest{14},
						AccessExpires: 300, RefreshExpires: 500,
					}
				case "new binding in place":
					d.Grant.Binding = Digest{15}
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
			s.Close()
			after := read(t, openStore(t, c))
			if tc == "abort" {
				if err != abort || !reflect.DeepEqual(before, after) {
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
	err := s.Update(func(d *Data) error {
		*d = linked()
		d.Notifications.Queue = []Notification{{Time: 10, Device: "heater", Projection: Projection{Online: true}}}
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
			data.Notifications.Accepted = map[string]Projection{"heater": {Online: true}, "hall": {Online: true}}
			must(t, s.Update(func(d *Data) error { *d = data; return nil }))
			s.Close()
			s = openStore(t, c)
			pending := func(r *device.Registry) ([]Notification, error) {
				return s.PendingNotifications(data.Grant.Binding, data.Grant.Generation, r)
			}
			before := pair(t, c)
			got, err := pending(current)
			must(t, err)
			if !reflect.DeepEqual(got, data.Notifications.Queue) || got[0].Mapping != heater.Fingerprint() {
				t.Fatal("lost original mapping or retry state")
			}
			for _, wrong := range [][2]Digest{{{21}, data.Grant.Generation}, {data.Grant.Binding, {22}}} {
				if q, err := s.PendingNotifications(wrong[0], wrong[1], current); err != nil || len(q) != 0 {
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
			s.Close()
			s = openStore(t, c)
			got, err = pending(current)
			must(t, err)
			n := read(t, s).Data.Notifications
			if !reflect.DeepEqual(got, []Notification{keep}) || len(n.Accepted) != 1 || !n.Accepted["hall"].Online {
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
	}
}
