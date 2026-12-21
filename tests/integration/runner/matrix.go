package main

import (
	"strings"

	"github.com/miron4dev/alisa-ha-adapter/tests/simulator"
)

const (
	replacement = "climate.zone_8"
	studioID    = "studio-control"
	devicesPath = "/v1.0/user/devices"
	queryPath   = devicesPath + "/query"
)

var mappingFilters = map[string][]string{
	"independent": {zone, wall},
	"single":      {zone},
	"added":       {living, zone},
	"replaced":    {living, replacement},
	"approved":    {living, replacement},
	"unchanged":   {living, replacement},
	"removed":     {replacement},
}

func (m mock) matrix(step string) error {
	if name, ok := strings.CutPrefix(step, "begin-"); ok {
		records, err := journal()
		if err != nil || len(records) != 0 {
			return errSubscription
		}
		if err := m.verifyJournal(); err != nil {
			return errJournal
		}
		if err := m.unit(); err != nil {
			return err
		}
		frame := discoveryHouseholdFrame()
		if mappingFilters[name] != nil {
			frame = mappingFrame(name)
		}
		sessions := []simulator.Session{{Frames: []simulator.Frame{frame}}}
		if name == "readings" {
			// Omit the old CO2 entity altogether. Merging snapshots would
			// incorrectly preserve its previous reading after reconnect.
			next := map[string]map[string]any{}
			for _, id := range filters["household"] {
				if id == co2 {
					continue
				}
				state, attrs := entity(id)
				next[id] = map[string]any{"s": state, "a": attrs}
			}
			sessions = append(sessions, simulator.Session{Frames: []simulator.Frame{simulator.CompactAddFrame(next)}})
		}
		return program(sessions...)
	}
	if name, ok := strings.CutPrefix(step, "end-"); ok {
		filter := mappingFilters[name]
		if filter == nil {
			filter = filters["household"]
		}
		n := 1
		if name == "readings" {
			n++
		}
		records, err := journal()
		if err != nil || len(records) != n {
			return errSubscription
		}
		for _, r := range records {
			if !subscriptionOK(r, filter) {
				return errSubscription
			}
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
		return saveGrant("matrix", g)
	}
	g, err := loadGrant("matrix")
	if err != nil {
		return err
	}
	a := heating{m, ad.client, g}
	if step == "readings" {
		if err := m.expectReads("/api/config"); err != nil {
			return err
		}
	} else if err := m.verifyReads("/api/config"); err != nil {
		return err
	}
	switch step {
	case "readings":
		return a.readings()
	case "seed":
		return a.write("retained", increase, "23")
	case "count", "bytes":
		return a.capacity(step)
	case "redirect", "missing", "wrong-entity", "bad-read", "slow-read", "read-reset":
		return a.confirmationFault(step)
	case "requests":
		return a.requests()
	case "expired":
		return a.expiredAndRevoked()
	}
	if mappingFilters[step] == nil {
		return errAssertion
	}
	return a.mapping(step)
}

func mappingFrame(name string) simulator.Frame {
	entries := map[string]map[string]any{}
	for _, id := range mappingFilters[name] {
		state, attrs := mappingEntity(id)
		entries[id] = map[string]any{"s": state, "a": attrs}
	}
	return simulator.CompactAddFrame(entries)
}

func mappingEntity(id string) (string, map[string]any) {
	if id == wall {
		return "-2.25", map[string]any{"unit_of_measurement": "°C"}
	}
	state, attrs := entity(zone)
	attrs["min_temp"], attrs["max_temp"] = 5, 25
	attrs["target_temp_step"], attrs["current_humidity"] = 1, 38.5
	if id == living {
		attrs["target_temp_step"] = 0.5
	}
	return state, attrs
}

func mappedItem(id, value string) string {
	return strings.Replace(item(id, `"value":`+value), `"capabilities"`, `"custom_data":{"entity_id":"climate.decoy"},"capabilities"`, 1)
}

func (a heating) mappedWrite(req, id, entityID, value, target string) error {
	if err := a.accepted(entityID, target, 0); err != nil {
		return err
	}
	body := mappedItem(id, value)
	if err := a.send(req, batch(body), batch(result(id, "DONE"))); err != nil {
		return err
	}
	return a.checked(post(entityID, target))
}

func (a heating) mapping(stage string) error {
	descriptor := strings.Replace(wantStudioDiscovery, `"precision":0.5`, `"precision":1`, 1)
	ids := `{"id":"studio-control"}`
	states := item(studioID, `"value":20`)
	if stage == "independent" {
		ids += `,{"id":"studio-air"}`
		states += `,{"id":"studio-air","properties":[{"type":"devices.properties.float","state":{"instance":"temperature","value":-2.3}},{"type":"devices.properties.float","state":{"instance":"humidity","value":39}}]}`
	} else {
		descriptor, _, _ = strings.Cut(descriptor, `,{"id":"studio-air"`)
		ids += `,{"id":"living-heat"}`
		if len(mappingFilters[stage]) == 2 {
			_, tail, _ := strings.Cut(wantHouseholdDiscovery, `"devices":[`)
			heat, _, _ := strings.Cut(tail, `,{"id":"living-air"`)
			descriptor += "," + heat
			states += "," + item(heatID, `"value":20`)
		} else {
			states += `,{"id":"living-heat","error_code":"DEVICE_NOT_FOUND"}`
		}
		descriptor += `]}}`
	}
	if stage == "approved" || stage == "unchanged" || stage == "removed" {
		descriptor = strings.Replace(descriptor, `"max":23`, `"max":24`, 1)
	}
	status, _, body, err := yandexReq(a.client, "GET", devicesPath, "", "example-42", a.Access)
	if err != nil || status != 200 || string(body) != descriptor {
		return errAssertion
	}
	if err := awaitQueryMatch(a.client, a.Access, `{"devices":[`+ids+`]}`, `{"request_id":"poll-1",`+batch(states)[1:]); err != nil {
		return err
	}
	switch stage {
	case "independent", "single":
		return a.mappedWrite(stage, studioID, zone, "20.5", "21")
	case "added":
		if err := a.mappedWrite("original", studioID, zone, "20.5", "21"); err != nil {
			return err
		}
		return a.mappedWrite("second", heatID, living, "20.5", "20.5")
	case "replaced":
		old := mappedItem(studioID, "20.5")
		if err := a.send("original", batch(old), ""); err != nil {
			return err
		}
		if err := a.verifyJournal(); err != nil {
			return errJournal
		}
		return a.mappedWrite(stage, studioID, replacement, "25", "23")
	case "approved", "unchanged":
		return a.mappedWrite(stage, studioID, replacement, "25", "24")
	case "removed":
		if err := a.send("second", batch(mappedItem(heatID, "20.5")), ""); err != nil {
			return err
		}
		return a.send("removed", batch(item(heatID, increase)), batch(`{"id":"living-heat",`+outcome("DEVICE_NOT_FOUND")+"}"))
	}
	return errAssertion
}
