package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/tests/simulator"
)

const (
	actionPath  = "/v1.0/user/devices/action"
	servicePath = "/api/services/climate/set_temperature"
	livingState = "/api/states/" + living
	heatID      = "living-heat"
	increase    = `"relative":true,"value":2`
	unreachable = "DEVICE_UNREACHABLE"
)

func (m mock) actions(step string) error {
	switch step {
	case "begin":
		if err := m.unit(); err != nil {
			return err
		}
		entries := map[string]map[string]any{}
		for _, id := range append(slices.Clone(filters["household"]), zone) {
			state, attrs := entity(id)
			if id == living || id == zone {
				attrs["min_temp"], attrs["max_temp"] = 5, 25
				attrs["current_temperature"] = 20.4
				if id == zone {
					delete(attrs, "target_temp_step")
				}
			}
			entries[id] = map[string]any{"s": state, "a": attrs}
		}
		return program(simulator.Session{Frames: []simulator.Frame{simulator.CompactAddFrame(entries)}})
	case "end":
		records, err := journal()
		ids := append(slices.Clone(filters["household"]), zone)
		slices.Sort(ids)
		if err != nil || len(records) != 1 || !subscriptionOK(records[0], ids) {
			return errSubscription
		}
		if err := m.verifyJournal(); err != nil {
			return errJournal
		}
		return program()
	}
	ad, err := newMock("adapter:8443", "adapter")
	if err != nil {
		return err
	}
	if step == "link" {
		g, err := linkGrant(ad.client, true, "basic")
		if err != nil {
			return err
		}
		if err := saveGrant("actions", g); err != nil {
			return err
		}
	}
	if step == "link" || step == "restart" || step == "interrupt" || step == "replay" {
		if err := m.verifyReads("/api/config"); err != nil {
			return err
		}
	}
	if step == "link" {
		return nil
	}
	g, err := loadGrant("actions")
	if err != nil {
		return err
	}
	a := heating{m, ad.client, g}
	switch step {
	case "preflight":
		return a.preflight()
	case "grid":
		return a.grid()
	case "mixed":
		return a.mixed()
	case "limits":
		return a.limits()
	case "parallel":
		return a.parallel()
	case "restart":
		if err := a.narrowed(); err != nil {
			return err
		}
		return a.write("restart", `"value":30`, "23")
	case "serial":
		return a.serial()
	case "interrupt":
		return a.interrupt()
	case "replay":
		if err := a.single("interrupt", increase, unreachable); err != nil {
			return err
		}
		return a.verifyJournal()
	case "readback":
		return a.readback()
	case "late":
		return a.late()
	case "faults":
		return a.faults()
	}
	return errAssertion
}

type heating struct {
	mock
	client *http.Client
	savedGrant
}

func batch(items ...string) string {
	return `{"payload":{"devices":[` + strings.Join(items, ",") + `]}}`
}

func capability(fields string) string {
	return `{"type":"devices.capabilities.range","state":{"instance":"temperature",` + fields + `}}`
}

func item(id, fields string) string {
	return `{"id":"` + id + `","capabilities":[` + capability(fields) + `]}`
}

func outcome(code string) string {
	if code == "DONE" {
		return `"action_result":{"status":"DONE"}`
	}
	return `"action_result":{"status":"ERROR","error_code":"` + code + `"}`
}

func result(id, code string) string { return item(id, outcome(code)) }

func (a heating) send(id, body, want string) error {
	start := time.Now()
	status, hdr, data, err := yandexReq(a.client, "POST", actionPath, body, id, a.Access)
	if err != nil || time.Since(start) > 2*time.Second {
		return errWrite
	}
	if want == "" {
		if status != 400 || len(data) != 0 {
			return errWrite
		}
		return nil
	}
	expected := `{"request_id":"` + id + `",` + want[1:]
	if status != 200 || hdr.Get("Content-Type") != "application/json" || hdr.Get("Cache-Control") != "no-store" || string(data) != expected {
		return errWrite
	}
	return nil
}

func (a heating) single(id, fields, code string) error {
	return a.send(id, batch(item(heatID, fields)), batch(result(heatID, code)))
}

func post(entity, target string) operation {
	return operation{"POST", servicePath, `{"entity_id":"` + entity + `","temperature":` + target + `}`}
}

func changed(entity, target string) string {
	return `{"entity_id":"` + entity + `","state":"heat","attributes":{"temperature":` + target + `}}`
}

// Match exact service bytes and credentials. Check the complete request
// journal separately so retries and unexpected reads cannot go unnoticed.
func (m mock) service(op operation, response string) error {
	token, err := os.ReadFile("/roots/ha_token")
	if err != nil {
		return err
	}
	mapping := fmt.Sprintf(`{"request":{"method":"POST","url":%q,"headers":{"Authorization":{"equalTo":%q},"Content-Type":{"equalTo":"application/json"}},"bodyPatterns":[{"equalTo":%q}]},"response":{%s}}`, servicePath, "Bearer "+string(token), op.Body, response)
	return m.admin("POST", "mappings", mapping, nil)
}

func (m mock) accepted(entity, target string, delay int) error {
	return m.service(post(entity, target), fmt.Sprintf(`"status":200,"fixedDelayMilliseconds":%d,"body":%q`, delay, "["+changed(entity, target)+"]"))
}

func (m mock) checked(ops ...operation) error {
	if err := m.verifyJournal(ops...); err != nil {
		return errJournal
	}
	return m.reset()
}

func (a heating) live(change map[string]any, want string, remove ...string) error {
	if err := pushFrame(simulator.CompactChangeFrame(living, change, remove...)); err != nil {
		return err
	}
	return awaitQueryMatch(a.client, a.Access, `{"devices":[{"id":"living-heat"}]}`, `{"request_id":"poll-1",`+batch(want)[1:])
}

func (a heating) target(value string) error {
	return a.live(map[string]any{"a": map[string]any{"temperature": json.Number(value)}}, item(heatID, `"value":`+value))
}

func (a heating) write(id, fields, target string) error {
	if err := a.accepted(living, target, 0); err != nil {
		return err
	}
	if err := a.single(id, fields, "DONE"); err != nil {
		return err
	}
	if err := a.checked(post(living, target)); err != nil {
		return err
	}
	return a.target(target)
}

func (a heating) preflight() error {
	valid := item(heatID, increase)
	body := batch(valid)
	limit := body + strings.Repeat(" ", (64<<10)-len(body))
	repeated := strings.Replace(valid, `]}`, ","+capability(increase)+`]}`, 1)
	for _, bad := range []string{"", "{", "{}", body + "{}", batch(), batch(valid, valid), batch(repeated),
		batch(valid, `{"id":"study","capabilities":[]}`), strings.Replace(body, `"value"`, `"value":1,"value"`, 1),
		batch(valid, item(strings.Repeat("x", 4900), increase)), limit + " "} {
		if err := a.send("boundary", bad, ""); err != nil {
			return err
		}
	}
	req, err := http.NewRequest("POST", "https://adapter:8443"+actionPath, strings.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+a.Access)
	req.Header.Set("X-Request-Id", "boundary")
	req.Header.Set("Content-Type", "text/plain")
	resp, err := a.client.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 400 {
		return errWrite
	}
	status, _, _, err := yandexReq(a.client, "POST", actionPath, body, "boundary", randomToken())
	if err != nil || status != 401 {
		return errWrite
	}
	if err := a.verifyJournal(); err != nil {
		return errJournal
	}
	noop := batch(item(heatID, `"value":20`))
	if err := a.send("boundary", noop+strings.Repeat(" ", (64<<10)-len(noop)), batch(result(heatID, "DONE"))); err != nil {
		return err
	}
	// Include the request ID and the longest possible result in the
	// projection, even though a successful response will be shorter.
	missing := func(id string) string { return `{"id":"` + id + `",` + outcome("DEVICE_NOT_FOUND") + "}" }
	size := len(`{"request_id":"exact",`) + len(batch(result(heatID, unreachable), missing(""))) - 1
	id := strings.Repeat("x", 5000-size)
	request := batch(valid, item(id, increase))
	if err := a.send("longer", request, ""); err != nil {
		return err
	}
	if err := a.verifyJournal(); err != nil {
		return errJournal
	}
	if err := a.accepted(living, "22", 0); err != nil {
		return err
	}
	if err := a.send("exact", request, batch(result(heatID, "DONE"), missing(id))); err != nil {
		return err
	}
	if err := a.checked(post(living, "22")); err != nil {
		return err
	}
	return a.target("22")
}

func (a heating) grid() error {
	if err := a.write("absolute", `"relative":false,"value":21`, "21"); err != nil {
		return err
	}
	if err := a.write("example-42", increase, "23"); err != nil {
		return err
	}
	if err := awaitQueryMatch(a.client, a.Access, `{"devices":[{"id":"living-air"}]}`,
		`{"request_id":"poll-1","payload":{"devices":[{"id":"living-air","properties":[{"type":"devices.properties.float","state":{"instance":"temperature","value":20.4}},{"type":"devices.properties.float","state":{"instance":"humidity","value":50}},{"type":"devices.properties.float","state":{"instance":"co2_level","value":550}}]}]}}`,
	); err != nil {
		return err
	}
	if err := a.single("example-42", increase, "DONE"); err != nil {
		return err
	}
	if err := a.send("example-42", batch(item(heatID, `"value":18`)), ""); err != nil {
		return err
	}
	if err := a.single("unchanged", `"value":23`, "DONE"); err != nil {
		return err
	}
	if err := a.verifyJournal(); err != nil {
		return errJournal
	}
	for _, tc := range []struct{ id, fields, target string }{
		{"decrease", `"relative":true,"value":-2`, "21"},
		{"floor", `"value":1`, "16"},
		{"ceiling", `"value":39`, "24"},
		{"tie", `"value":20.25`, "20.5"},
	} {
		if err := a.write(tc.id, tc.fields, tc.target); err != nil {
			return err
		}
	}
	return nil
}

func (a heating) mixed() error {
	for i, fields := range []string{`"value":null`, `"value":"22"`, `"value":false`, `"value":[]`, `"value":{}`, `"value":2,"relative":1`, `"value":2,"relative":null`} {
		if err := a.single(fmt.Sprintf("invalid-%d", i), fields, "INVALID_VALUE"); err != nil {
			return err
		}
	}
	// Exercise distinct failures and a valid range on the same device.
	extra := func(device, fields string) string {
		wrongType := strings.Replace(capability(fields), "range", "on_off", 1)
		wrongInstance := strings.Replace(capability(fields), "temperature", "humidity", 1)
		return strings.Replace(device, `"capabilities":[`, `"capabilities":[`+wrongType+","+wrongInstance+",", 1)
	}
	req := batch(item("living-air", increase), extra(item(heatID, `"value":21`), increase), item("absent", increase), item("study", `"value":"20"`))
	want := batch(result("living-air", "INVALID_ACTION"), extra(result(heatID, "DONE"), outcome("INVALID_ACTION")),
		`{"id":"absent",`+outcome("DEVICE_NOT_FOUND")+"}", result("study", "INVALID_VALUE"))
	if err := a.accepted(living, "21", 0); err != nil {
		return err
	}
	if err := a.send("mixed", req, want); err != nil {
		return err
	}
	if err := a.checked(post(living, "21")); err != nil {
		return err
	}
	if err := a.target("21"); err != nil {
		return err
	}
	for _, tc := range []struct{ mode, query, code string }{
		{"off", "DEVICE_OFF", "DEVICE_OFF"}, {"heat_cool", unreachable, "INVALID_ACTION"},
	} {
		if err := a.live(map[string]any{"s": tc.mode}, `{"id":"living-heat","error_code":"`+tc.query+`"}`); err != nil {
			return err
		}
		if err := a.single(tc.mode, increase, tc.code); err != nil {
			return err
		}
	}
	if err := a.live(map[string]any{"s": "heat"}, item(heatID, `"value":21`), "target_temp_step"); err != nil {
		return err
	}
	// Only study has an approved step override.
	if err := a.accepted(zone, "22", 0); err != nil {
		return err
	}
	if err := a.send("override", batch(item(heatID, increase), item("study", increase)), batch(result(heatID, "INTERNAL_ERROR"), result("study", "DONE"))); err != nil {
		return err
	}
	return a.checked(post(zone, "22"))
}

func (a heating) narrowed() error {
	return awaitDiscoveryContains(a.client, a.Access, `"min":17,"max":23,"precision":0.5`)
}

func (a heating) limits() error {
	for _, tc := range []struct {
		lo, hi              int
		target, input, want string
	}{
		{17, 23, "20", "1", "17"}, {5, 25, "21", "30", "23"},
	} {
		if err := a.live(map[string]any{"a": map[string]any{"min_temp": tc.lo, "max_temp": tc.hi, "target_temp_step": 0.5, "temperature": json.Number(tc.target)}}, item(heatID, `"value":`+tc.target)); err != nil {
			return err
		}
		if err := a.narrowed(); err != nil {
			return err
		}
		if err := a.write("limits-"+tc.want, `"value":`+tc.input, tc.want); err != nil {
			return err
		}
	}
	return nil
}

// Two 900ms calls can only both finish within one HA budget if rooms overlap.
func (a heating) parallel() error {
	if err := a.accepted(living, "21", 900); err != nil {
		return err
	}
	if err := a.accepted(zone, "21", 900); err != nil {
		return err
	}
	if err := a.send("parallel", batch(item("study", `"value":21`), item(heatID, `"value":21`)), batch(result("study", "DONE"), result(heatID, "DONE"))); err != nil {
		return err
	}
	x, y := post(living, "21"), post(zone, "21")
	if a.verifyJournal(x, y) != nil && a.verifyJournal(y, x) != nil {
		return errJournal
	}
	return a.reset()
}

func (a heating) serial() error {
	for _, v := range []string{"22", "21"} {
		if err := a.accepted(living, v, 250); err != nil {
			return err
		}
	}
	// Three concurrent deliveries, two distinct deltas from a confirmed 23.
	done := make(chan error, 3)
	for _, id := range []string{"one", "two", "one"} {
		go func() { done <- a.single(id, `"relative":true,"value":-1`, "DONE") }()
	}
	for range 3 {
		if err := <-done; err != nil {
			return err
		}
	}
	return a.checked(post(living, "22"), post(living, "21"))
}

var readLiving = operation{Method: "GET", URL: livingState}

func (a heating) empty(target, read string, delay int) error {
	if err := a.service(post(living, target), fmt.Sprintf(`"status":200,"body":"[]","fixedDelayMilliseconds":%d`, delay)); err != nil {
		return err
	}
	return a.stubRead(livingState, 200, changed(living, read))
}

func (a heating) waitRead(target string) error {
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if a.verifyJournal(post(living, target), readLiving) == nil {
			return nil
		}
		<-time.After(15 * time.Millisecond)
	}
	return errJournal
}

func (a heating) interrupt() error {
	if err := a.empty("22", "20", 0); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() {
		status, _, body, err := yandexReq(a.client, "POST", actionPath, batch(item(heatID, increase)), "interrupt", a.Access)
		if err != nil || status != 503 || len(body) != 0 {
			done <- errWrite
			return
		}
		done <- nil
	}()
	if err := a.waitRead("22"); err != nil {
		return err
	}
	fmt.Println("awaiting confirmation")
	if err := <-done; err != nil {
		return err
	}
	return a.checked(post(living, "22"), readLiving)
}

func (a heating) readback() error {
	if err := a.empty("22", "22", 0); err != nil {
		return err
	}
	if err := a.single("readback", increase, "DONE"); err != nil {
		return err
	}
	if err := a.checked(post(living, "22"), readLiving); err != nil {
		return err
	}
	if err := a.target("22"); err != nil {
		return err
	}
	if err := a.empty("21", "22", 0); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- a.single("delayed", `"value":21`, "DONE") }()
	if err := a.waitRead("21"); err != nil {
		return err
	}
	if err := a.target("21"); err != nil {
		return err
	}
	if err := <-done; err != nil {
		return err
	}
	return a.checked(post(living, "21"), readLiving)
}

func (a heating) late() error {
	// A delayed POST and mismatched readback must share one deadline.
	if err := a.empty("23", "21", 650); err != nil {
		return err
	}
	if err := a.accepted(zone, "22", 0); err != nil {
		return err
	}
	req := batch(item(heatID, increase), item("study", increase))
	want := batch(result(heatID, unreachable), result("study", "DONE"))
	start := time.Now()
	if err := a.send("late", req, want); err != nil {
		return err
	}
	if elapsed := time.Since(start); elapsed < 1300*time.Millisecond || elapsed > 1800*time.Millisecond {
		return errWrite
	}
	x, y := post(living, "23"), post(zone, "22")
	if a.verifyJournal(x, y, readLiving) != nil && a.verifyJournal(y, x, readLiving) != nil {
		return errJournal
	}
	if err := a.reset(); err != nil {
		return err
	}
	if err := a.target("23"); err != nil {
		return err
	}
	if err := a.send("late", req, want); err != nil {
		return err
	}
	// A fresh G0 is required despite the late matching snapshot.
	if err := a.stubRead(livingState, 200, changed(living, "22")); err != nil {
		return err
	}
	if err := a.accepted(living, "20", 0); err != nil {
		return err
	}
	if err := a.single("fresh", `"relative":true,"value":-2`, "DONE"); err != nil {
		return err
	}
	return a.checked(readLiving, post(living, "20"))
}

func (a heating) faults() error {
	// Keep 401 last because HA credential rejection stops the subscription.
	for _, tc := range []struct{ id, response, code string }{
		{"malformed", `"status":200,"body":"["`, "INTERNAL_ERROR"},
		{"denied", `"status":403`, "INTERNAL_ERROR"},
		{"missing", `"status":404`, "INTERNAL_ERROR"},
		{"server", `"status":503`, "INTERNAL_ERROR"},
		{"reset", `"fault":"CONNECTION_RESET_BY_PEER"`, unreachable},
		{"timeout", `"status":200,"fixedDelayMilliseconds":2500,"body":"[]"`, unreachable},
		{"unauthorized", `"status":401`, "INTERNAL_ERROR"},
	} {
		if err := a.stubRead(livingState, 200, changed(living, "20")); err != nil {
			return err
		}
		if err := a.service(post(living, "22"), tc.response); err != nil {
			return err
		}
		for range 2 {
			if err := a.single(tc.id, increase, tc.code); err != nil {
				return err
			}
		}
		if err := a.checked(readLiving, post(living, "22")); err != nil {
			return err
		}
	}
	return nil
}
