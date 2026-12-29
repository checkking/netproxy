package netproxy

import (
	"bytes"
	"testing"
)

func TestProtocolRequestRoundTrip(t *testing.T) {
	var request bytes.Buffer
	if err := writeRequest(&request, "separate-password", "example.com", 443); err != nil {
		t.Fatal(err)
	}
	destination, port, err := readRequest(&request, "separate-password")
	if err != nil {
		t.Fatal(err)
	}
	if destination != "example.com:443" || port != 443 {
		t.Fatalf("got destination %q and port %d", destination, port)
	}
}

func TestProtocolRejectsWrongPassword(t *testing.T) {
	var request bytes.Buffer
	if err := writeRequest(&request, "correct-password", "example.com", 443); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readRequest(&request, "wrong-password"); err == nil {
		t.Fatal("expected authentication failure")
	}
}

func TestProtocolRejectsInvalidPassword(t *testing.T) {
	for _, password := range []string{"", "line\nbreak", "zero\x00byte"} {
		if validPassword(password) {
			t.Errorf("validPassword(%q) = true; want false", password)
		}
	}
}
