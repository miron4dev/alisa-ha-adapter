package haentity

import (
	"encoding/json"
	"testing"
)

func TestEntityClone(t *testing.T) {
	empty := Entity{State: "off"}.Clone()
	if empty.State != "off" || empty.Attributes != nil {
		t.Fatalf("unexpected empty clone: %+v", empty)
	}

	orig := Entity{
		State: "heat",
		Attributes: map[string]json.RawMessage{
			"temperature": json.RawMessage("21.5"),
		},
	}
	cp := orig.Clone()
	cp.Attributes["temperature"][0] = '9'
	if string(orig.Attributes["temperature"]) != "21.5" {
		t.Fatalf("Clone aliased attribute bytes: %q", string(orig.Attributes["temperature"]))
	}
}
