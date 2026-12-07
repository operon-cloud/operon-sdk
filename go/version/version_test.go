package version

import "testing"

func TestStringReturnsDefaultVersion(t *testing.T) {
	if got := String(); got != "v2.0.0" {
		t.Fatalf("expected v2.0.0, got %s", got)
	}
}
