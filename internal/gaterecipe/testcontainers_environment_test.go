package gaterecipe

import (
	"os"
	"testing"
)

// TestHostedGoTestEnvironmentsDisableRyuk checks the setting the test binary
// actually receives, not a copy of the CI configuration.
func TestHostedGoTestEnvironmentsDisableRyuk(t *testing.T) {
	t.Parallel()
	if os.Getenv("GITHUB_ACTIONS") != "true" {
		return // Local runs need not share the hosted cleanup policy.
	}
	if got := os.Getenv("TESTCONTAINERS_RYUK_DISABLED"); got != "true" {
		t.Error("hosted Go tests require TESTCONTAINERS_RYUK_DISABLED=true")
	}
}
