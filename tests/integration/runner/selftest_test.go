package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/tests/simulator"
)

func TestInterruptedStream(t *testing.T) {
	s := simulator.New("synthetic", http.NotFoundHandler())
	frames := []simulator.Frame{{Event: json.RawMessage(`{"a":{}}`)}, {Event: json.RawMessage(`{"r":["climate.zone_7"]}`), Interrupt: true}}
	s.Reset([]simulator.Session{{Frames: frames}})
	server := httptest.NewTLSServer(s)
	defer server.Close()
	client := mock{strings.TrimPrefix(server.URL, "https://"), server.Client()}
	if err := client.stream("synthetic", 1, frames); err != nil {
		t.Fatal(err)
	}
}

func TestIsolationProbeCredentials(t *testing.T) {
	const password = "synthetic-backend-only"
	t.Setenv("MOCK_PASSWORD", password)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok || user == "runner" || pass == password || pass == "" {
			t.Error("expected dummy credentials for isolation probe")
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()
	client := mock{strings.TrimPrefix(server.URL, "https://"), server.Client()}
	if err := client.probeAdmin(); err != nil {
		t.Fatal("isolation probe failed")
	}
	if err := client.admin("GET", "requests", "", nil); !errors.Is(err, errAssertion) {
		t.Fatal("admin client must reject non-backend destinations")
	}
}

func TestSubscriptionJournal(t *testing.T) {
	valid := simulator.Record{At: time.Now(), ID: 1, Authorized: true, Entities: []string{zone, wall}}
	if !subscriptionOK(valid, filters["studio"]) {
		t.Fatal("valid filter rejected")
	}
	for _, ids := range [][]string{nil, {zone}, {zone, zone}, {zone, wall, "sensor.unrelated"}} {
		r := valid
		r.Entities = ids
		if subscriptionOK(r, filters["studio"]) {
			t.Fatal("invalid subscription accepted")
		}
	}
	valid.Unexpected = true
	if subscriptionOK(valid, filters["studio"]) {
		t.Fatal("unexpected upgrade accepted")
	}
}
