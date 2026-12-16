package thermostat

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/miron4dev/alisa-ha-adapter/internal/device"
)

func TestValidateApproval(t *testing.T) {
	lim := limits("16", "24", "")
	// Empty approval stays empty.
	if got, err := (Approval{}).Validate(lim); err != nil || got != (Approval{}) {
		t.Fatalf("empty: got %+v err %v", got, err)
	}
	// Numerically equal limits canonicalize to configured spelling.
	a := Approval{
		Limits: limits("16.00", "24.0", ""),
		Range:  rng("17.0", "21.00", "0.50"),
	}
	got, err := a.Validate(lim)
	if err != nil {
		t.Fatalf("validate failed: %v", err)
	}
	want := Approval{Limits: lim, Range: rng("17", "21", "0.5")}
	if got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	// Changed numeric limits reset to empty approval.
	if got, err := a.Validate(limits("16", "25", "")); err != nil || got != (Approval{}) {
		t.Fatalf("limit change reset failed: got %+v err %v", got, err)
	}
	// Corrupt approval (out of bounds / zero step / <2 points) returns ErrApproval.
	for _, bad := range []Approval{
		{Limits: lim, Range: rng("15", "24", "0.5")},
		{Limits: lim, Range: rng("16", "25", "0.5")},
		{Limits: lim, Range: rng("17", "21", "0")},
		{Limits: lim, Range: rng("17", "17", "0.5")},
		{Limits: lim, Range: rng("17.1", "21", "0.5")},
	} {
		if _, err := bad.Validate(lim); !errors.Is(err, ErrApproval) {
			t.Fatalf("bad %+v: got err %v, want ErrApproval", bad, err)
		}
	}
}

func TestEvaluateLimits(t *testing.T) {
	lim := limits("16", "24", "")
	heat := with(fixture(t, "heat"), "min_temp", "17", "max_temp", "23", "target_temp_step", "0.5")

	// First range established from valid snapshot (including off, excluding unavailable).
	unavail := heat
	unavail.State = "unavailable"
	if next, blocked, err := EvaluateLimits(lim, Approval{}, unavail); !blocked || err == nil || next != (Approval{}) {
		t.Fatalf("unavailable should not create first approval: %+v blocked=%v err=%v", next, blocked, err)
	}
	off := heat
	off.State = "off"
	first, blocked, err := EvaluateLimits(lim, Approval{}, off)
	if blocked || err != nil || first.Range != rng("17", "23", "0.5") {
		t.Fatalf("off first approval failed: %+v blocked=%v err=%v", first, blocked, err)
	}

	// Coarsen step to 1, then observe incompatible step 1.5 with max 21.
	step1, blocked, err := EvaluateLimits(lim, first, with(heat, "target_temp_step", "1"))
	if blocked || err != nil || step1.Range != rng("17", "23", "1") {
		t.Fatalf("step 1 failed: %+v blocked=%v err=%v", step1, blocked, err)
	}
	narrowed, blocked, _ := EvaluateLimits(lim, step1, with(heat, "max_temp", "21", "target_temp_step", "1.5"))
	if !blocked || narrowed.Range != rng("17", "21", "1") {
		t.Fatalf("incompatible step narrowing failed: %+v blocked=%v", narrowed, blocked)
	}
	// Restore compatible step 1 with wider max 23 -> stays 17..21/1 and unblocks.
	restored, blocked, err := EvaluateLimits(lim, narrowed, with(heat, "max_temp", "23", "target_temp_step", "1"))
	if blocked || err != nil || restored.Range != rng("17", "21", "1") {
		t.Fatalf("restore failed: %+v blocked=%v err=%v", restored, blocked, err)
	}

	// Disjoint range (<2 points) keeps last valid descriptor and blocks; wide range auto-recovers.
	disjoint, blocked, _ := EvaluateLimits(lim, restored, with(heat, "min_temp", "22", "max_temp", "23", "target_temp_step", "1"))
	if !blocked || disjoint != restored {
		t.Fatalf("disjoint range failed: %+v blocked=%v", disjoint, blocked)
	}
	rec, blocked, err := EvaluateLimits(lim, disjoint, with(heat, "min_temp", "17", "max_temp", "23", "target_temp_step", "1"))
	if blocked || err != nil || rec != restored {
		t.Fatalf("disjoint auto-recovery failed: %+v blocked=%v err=%v", rec, blocked, err)
	}

	// Valid bounds narrow even when features=0.
	noFeat, blocked, supportErr := EvaluateLimits(lim, rec, with(heat, "max_temp", "20", "target_temp_step", "1", "supported_features", "0"))
	if blocked || supportErr == nil || noFeat.Range != rng("17", "20", "1") {
		t.Fatalf("features=0 narrowing failed: %+v blocked=%v supportErr=%v", noFeat, blocked, supportErr)
	}

	// Inverted bounds or °F unit do not corrupt saved range.
	inv, blocked, _ := EvaluateLimits(lim, noFeat, with(heat, "min_temp", "22", "max_temp", "18"))
	if !blocked || inv != noFeat {
		t.Fatalf("inverted bounds corrupted range: %+v", inv)
	}
	fUnit, blocked, _ := EvaluateLimits(lim, noFeat, with(heat, "max_temp", "18", "temperature_unit", `"°F"`))
	if !blocked || fUnit != noFeat {
		t.Fatalf("°F unit corrupted range: %+v", fUnit)
	}
}

func TestTargetAndRequestHelpers(t *testing.T) {
	if err := ValidateRequest(Request{Value: json.RawMessage("20.5")}); err != nil {
		t.Fatalf("valid request rejected: %v", err)
	}
	if err := ValidateRequest(Request{Value: json.RawMessage(`"20.5"`)}); !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("string value not rejected: %v", err)
	}
	s := Snapshot{
		Current: true, Unit: "°C", State: "heat",
		Attributes: map[string]json.RawMessage{"temperature": []byte("2.05e1")},
	}
	if got, ok := s.CanonicalTarget(); !ok || got != "20.5" {
		t.Fatalf("CanonicalTarget=%q ok=%v", got, ok)
	}
	if !s.ReportsTarget("20.5") || s.ReportsTarget("20.500000000000001") {
		t.Fatalf("ReportsTarget exact decimal check failed")
	}
	a := Approval{Limits: device.Limits{Min: "16", Max: "24"}, Range: device.Range{Min: "17", Max: "21", Precision: "0.5"}}
	if !(Plan{Target: "20.5"}).TargetAllowed(a) || (Plan{Target: "22"}).TargetAllowed(a) {
		t.Fatalf("TargetAllowed check failed")
	}
}
