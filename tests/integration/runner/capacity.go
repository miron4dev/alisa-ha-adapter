package main

import (
	"encoding/json/v2"
	"strings"
)

// Keep the first real successful action for replay. Only the networkless
// fixture container writes these paired files while the adapter is stopped.
func seedActions(root, kind string) error {
	snap, rec, _, err := readPair(root)
	if err != nil || rec.Marker != "clean" || snap.Data.Grant == nil || len(snap.Data.Requests) == 0 {
		return errAssertion
	}
	first := snap.Data.Requests[0]
	if first.ID != hashTokenHex("retained") || first.Results[hashTokenHex(heatID)] != "DONE" {
		return errAssertion
	}
	records := []storeRequest{first}
	if kind == "count" {
		for len(records) < 1023 {
			copyOfFirst := first
			copyOfFirst.ID = randomHexDigest()
			records = append(records, copyOfFirst)
		}
	} else {
		// Use synthetic unconfigured result keys, sized to fill the byte quota
		// independently of the count quota. Their mapping has no device fingerprint.
		filler := func(n int) storeRequest {
			x, y := strings.Repeat("x", n), strings.Repeat("y", 4500)
			return storeRequest{ID: randomHexDigest(), Payload: randomHexDigest(), Expires: first.Expires,
				Mapping: hashTokenHex(x + "\x00" + y + "\x00"), Results: map[string]string{x: "DEVICE_NOT_FOUND", y: "DEVICE_NOT_FOUND"}}
		}
		for len(records) < 920 {
			records = append(records, filler(4500))
		}
		raw, err := json.Marshal(records)
		if err != nil {
			return err
		}
		const limit = 8 << 20
		over := len(raw) - limit
		for i := 1; over > 0 && i < len(records); i++ {
			cut := min(4499, over)
			records[i] = filler(4500 - cut)
			over -= cut
		}
		raw, err = json.Marshal(records)
		if err != nil || len(raw) != limit {
			return errAssertion
		}
	}
	snap.Data.Requests = records
	return writePair(root, snap, rec)
}

func (a heating) capacity(stage string) error {
	if stage == "count" {
		if err := a.write("last-slot", `"value":22`, "22"); err != nil {
			return err
		}
	}
	if err := a.emptyReply(userRoutes()[2], 503, nil); err != nil {
		return err
	}
	if err := a.single("retained", increase, "DONE"); err != nil {
		return err
	}
	if err := a.send("retained", batch(item(heatID, `"value":18`)), ""); err != nil {
		return err
	}
	return a.verifyJournal()
}
