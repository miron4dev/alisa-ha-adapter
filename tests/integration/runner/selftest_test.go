package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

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
