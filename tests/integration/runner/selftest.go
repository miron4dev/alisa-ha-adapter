package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/miron4dev/alisa-ha-adapter/tests/simulator"
)

const zone = "climate.zone_7"

func simulate(public, backend mock) error {
	token, err := os.ReadFile("/roots/ha_token")
	if err != nil {
		return err
	}
	first := []simulator.Frame{
		{Event: json.RawMessage(`{"a":{"climate.zone_7":{"s":"heat","a":{"temperature":21}}}}`)},
		{Event: json.RawMessage(`{"c":{"climate.zone_7":{"-":{"a":["temperature"]}}}}`), Delay: 20 * time.Millisecond},
		{Event: json.RawMessage(`{"r":["climate.zone_7"]}`)},
		{Event: json.RawMessage(`{"a":{"climate.zone_7":{"s":"off"}}}`), Interrupt: true},
	}
	next := []simulator.Frame{{Event: json.RawMessage(`{"a":{"climate.zone_7":{"s":"heat","a":{"temperature":19}}}}`)}}
	if err := program(simulator.Session{Frames: first}, simulator.Session{Frames: next}); err != nil {
		return err
	}
	for i, frames := range [][]simulator.Frame{first, next} {
		if err := public.stream(string(token), i+1, frames); err != nil {
			return err
		}
	}
	records, err := journal()
	if err != nil || len(records) != 2 {
		return errSubscription
	}
	for i, r := range records {
		if r.Unexpected || !r.Authorized || r.ID != i+1 || !slices.Equal(r.Entities, []string{zone}) || r.At.IsZero() {
			return errSubscription
		}
	}
	if err := public.delayedWrite(backend, string(token)); err != nil {
		return err
	}
	// Leave both journals and all scripts empty for the independent verify step.
	if err := backend.reset(); err != nil {
		return err
	}
	return program()
}

func (m mock) stream(token string, id int, frames []simulator.Frame) error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	c, _, err := websocket.Dial(ctx, "wss://"+m.host+"/api/websocket", &websocket.DialOptions{HTTPClient: m.client})
	if err != nil {
		return err
	}
	defer c.CloseNow()
	receive := func(kind string) bool {
		var msg struct{ Type string }
		return wsjson.Read(ctx, c, &msg) == nil && msg.Type == kind
	}
	if !receive("auth_required") {
		return errStream
	}
	auth := map[string]string{"type": "auth", "access_token": token}
	if wsjson.Write(ctx, c, auth) != nil || !receive("auth_ok") {
		return errStream
	}
	if err := wsjson.Write(ctx, c, map[string]any{"type": "subscribe_entities", "id": id, "entity_ids": []string{zone}}); err != nil {
		return err
	}
	var result struct {
		Type    string
		ID      int
		Success bool
	}
	if wsjson.Read(ctx, c, &result) != nil || result.Type != "result" || !result.Success || result.ID != id {
		return errStream
	}
	for _, f := range frames {
		if f.Interrupt {
			_, reader, err := c.Reader(ctx)
			if err != nil {
				return errStream
			}
			// EOF can terminate a fragment without surfacing a read error.
			// Check the partial payload and the connection loss separately.
			partial, _ := io.ReadAll(reader)
			if len(partial) == 0 || json.Valid(partial) {
				return errStream
			}
			if _, _, err := c.Read(ctx); err == nil || ctx.Err() != nil {
				return errStream
			}
			return nil
		}
		var msg struct {
			Type  string
			ID    int
			Event json.RawMessage
		}
		if wsjson.Read(ctx, c, &msg) != nil || msg.Type != "event" || msg.ID != id || !bytes.Equal(msg.Event, f.Event) {
			return errStream
		}
	}
	return nil
}

func (m mock) delayedWrite(backend mock, token string) error {
	op := operation{"POST", "/api/services/climate/set_temperature", `{"entity_id":"climate.zone_7","temperature":21}`}
	mapping := fmt.Sprintf(`{"request":{"method":%q,"url":%q,"headers":{
 "Authorization":{"equalTo":%q},"Content-Type":{"equalTo":"application/json"},"Host":{"equalTo":%q}}},
 "response":{"status":503,"fixedDelayMilliseconds":100}}`, op.Method, op.URL, "Bearer "+token, m.host)
	if err := backend.admin("POST", "mappings", mapping, nil); err != nil {
		return err
	}
	req, err := http.NewRequest(op.Method, "https://"+m.host+op.URL, strings.NewReader(op.Body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	start := time.Now()
	resp, err := m.client.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable || time.Since(start) < 100*time.Millisecond {
		return errWrite
	}
	if err := backend.verifyJournal(op); err != nil {
		return errJournal
	}
	return nil
}
