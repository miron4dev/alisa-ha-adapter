package peeraddr

import "testing"

func TestKey(t *testing.T) {
	for remote, want := range map[string]string{
		"192.0.2.1:42":           "192.0.2.1/32",
		"[::ffff:192.0.2.1]:443": "192.0.2.1/32",
		"[2001:db8:0:1::123]:80": "2001:db8:0:1::/64",
	} {
		got, err := Key(remote)
		if err != nil || got.String() != want {
			t.Errorf("Key(%q) = %v, %v", remote, got, err)
		}
	}
	if _, err := Key("invalid"); err == nil {
		t.Fatal("missing peer accepted")
	}
}
