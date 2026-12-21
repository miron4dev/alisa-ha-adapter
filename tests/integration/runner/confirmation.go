package main

import (
	"fmt"
	"os"
	"time"
)

// All GETs, including G0 after an uncertain POST, must have the right
// credential. Redirect targets stay within the journaled synthetic HA origin.
func (m mock) readFault(response string) error {
	token, err := os.ReadFile("/roots/ha_token")
	if err != nil {
		return err
	}
	mapping := fmt.Sprintf(`{"request":{"method":"GET","url":%q,"headers":{"Authorization":{"equalTo":%q}}},"response":{%s}}`, livingState, "Bearer "+string(token), response)
	return m.admin("POST", "mappings", mapping, nil)
}

func (a heating) confirmationFault(step string) error {
	const redirectReply = `"status":307,"headers":{"Location":"/api/states/climate.decoy"}`
	op := post(living, "23")
	if step == "redirect" {
		if err := a.service(op, redirectReply); err != nil {
			return err
		}
		if err := a.single("redirect", increase, "INTERNAL_ERROR"); err != nil {
			return err
		}
		if err := a.checked(op); err != nil {
			return err
		}
		// The next delta needs a pre-read. Reject its redirect without a POST.
		if err := a.readFault(redirectReply); err != nil {
			return err
		}
		if err := a.single("pre-read", increase, "INTERNAL_ERROR"); err != nil {
			return err
		}
		return a.checked(readLiving)
	}
	code := "INTERNAL_ERROR"
	response := `"status":200,"body":"{"`
	delay := 0
	switch step {
	case "missing":
		response, code = `"status":404`, unreachable
	case "wrong-entity":
		response = fmt.Sprintf(`"status":200,"body":%q`, changed(zone, "23"))
	case "read-reset":
		response, code = `"fault":"CONNECTION_RESET_BY_PEER"`, unreachable
	case "slow-read":
		delay = 650
		response, code = fmt.Sprintf(`"status":200,"fixedDelayMilliseconds":1400,"body":%q`, changed(living, "23")), unreachable
	case "bad-read":
	default:
		return errAssertion
	}
	if err := a.service(op, fmt.Sprintf(`"status":200,"body":"[]","fixedDelayMilliseconds":%d`, delay)); err != nil {
		return err
	}
	if err := a.readFault(response); err != nil {
		return err
	}
	start := time.Now()
	if err := a.single(step, increase, code); err != nil {
		return err
	}
	if elapsed := time.Since(start); step == "slow-read" && (elapsed < 1300*time.Millisecond || elapsed > 1800*time.Millisecond) {
		return errWrite
	}
	// Neither a failed confirming read nor a repeated delivery can resubmit.
	if err := a.single(step, increase, code); err != nil {
		return err
	}
	return a.checked(op, readLiving)
}
