//go:build unix

package terminal

import (
	"os"
	"testing"
)

func TestNonTerminal(t *testing.T) {
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	if Is(f) || Is(nil) {
		t.Error("accepted a non-terminal")
	}
	_ = f.Close()
	if Is(f) {
		t.Error("accepted a closed file")
	}
}
